"""Rule-based, local Windows security event detector."""
from __future__ import annotations
from collections import defaultdict, deque
from dataclasses import dataclass, asdict
from datetime import datetime, timedelta, timezone
import hashlib
import time
import json
import sqlite3
from pathlib import Path

RULES = {
    1116: ('high', 'Microsoft Defender malware detection'),
    1117: ('medium', 'Microsoft Defender remediation'),
    1118: ('high', 'Microsoft Defender remediation failed'),
    5001: ('high', 'Defender real-time protection disabled'),
    5013: ('high', 'Defender blocked a settings change'),
    5007: ('medium', 'Microsoft Defender configuration changed'),
    4698: ('medium', 'Scheduled task created'),
    4722: ('medium', 'Windows account enabled'),
    4726: ('high', 'Windows account deleted'),
    4740: ('medium', 'Windows account locked out'),
    4720: ('high', 'Windows user account created'),
    4728: ('high', 'Member added to security-enabled global group'),
    4732: ('high', 'Member added to security-enabled local group'),
    4697: ('high', 'Service installed (security audit)'),
    7045: ('medium', 'Service installed (System log)'),
    1102: ('critical', 'Security audit log cleared'),
    4719: ('high', 'System audit policy changed'),
    4625: ('low', 'Failed Windows logon'),
    4624: ('info', 'Successful Windows logon'),
}

@dataclass
class Event:
    channel: str
    record_id: int
    event_id: int
    timestamp: str
    provider: str
    message: str
    detection_id: str | None = None
    action_name: str | None = None
    source_ip: str | None = None
    target_username: str | None = None
    logon_type: int | None = None
    target_domain: str | None = None

    process_name: str | None = None
    parent_process: str | None = None
    command_line: str | None = None
    script_block: str | None = None
    target_sid: str | None = None
    member_sid: str | None = None
    workstation_name: str | None = None
    status: str | None = None
    sub_status: str | None = None
    subject_sid: str | None = None
    object_name: str | None = None
    remote_address: str | None = None
    payload: str | None = None


@dataclass
class Alert:
    rule: str
    severity: str
    title: str
    timestamp: str
    evidence: list[dict]

class Store:
    def __init__(self, path: str):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.execute('CREATE TABLE IF NOT EXISTS defender_detections (detection_id TEXT PRIMARY KEY, record_id INTEGER NOT NULL, observed TEXT NOT NULL)')
        self.db.execute('CREATE TABLE IF NOT EXISTS cursor (channel TEXT PRIMARY KEY, record_id INTEGER NOT NULL)')
        self.db.execute('CREATE TABLE IF NOT EXISTS log_discontinuities ('
                        'channel TEXT NOT NULL, kind TEXT NOT NULL, old_cursor INTEGER NOT NULL, '
                        'oldest INTEGER NOT NULL, newest INTEGER NOT NULL, observed TEXT NOT NULL, '
                        'PRIMARY KEY(channel,kind,old_cursor,oldest,newest))')
        self.db.execute('CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY, timestamp TEXT, severity TEXT, rule TEXT, payload TEXT)')
        self.db.execute('CREATE TABLE IF NOT EXISTS delivery (alert_id INTEGER PRIMARY KEY, sent_at TEXT, attempts INTEGER NOT NULL DEFAULT 0, last_error TEXT, FOREIGN KEY(alert_id) REFERENCES alerts(id))')
        self.db.execute('CREATE TABLE IF NOT EXISTS notification_state (alert_id INTEGER NOT NULL, channel TEXT NOT NULL, status TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, last_error TEXT, updated_at TEXT, PRIMARY KEY(alert_id, channel))')
        self.db.execute('CREATE TABLE IF NOT EXISTS notification_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)')
        # Upgrade old databases in place; leases live alongside notification status.
        # SQLite transactions serialize competing claims across processes.
        columns = {row[1] for row in self.db.execute('PRAGMA table_info(notification_state)')}
        if 'lease_owner' not in columns:
            self.db.execute('ALTER TABLE notification_state ADD COLUMN lease_owner TEXT')
        if 'lease_until' not in columns:
            self.db.execute('ALTER TABLE notification_state ADD COLUMN lease_until REAL')
        if 'next_attempt' not in columns:
            self.db.execute('ALTER TABLE notification_state ADD COLUMN next_attempt REAL')
        self.db.execute('CREATE TABLE IF NOT EXISTS channel_health (channel TEXT PRIMARY KEY, checked_at TEXT NOT NULL, last_success TEXT, error TEXT)')
        self.db.execute('CREATE TABLE IF NOT EXISTS emailed_config_changes (fingerprint TEXT PRIMARY KEY, queued_at REAL NOT NULL)')
        self.db.execute('CREATE TABLE IF NOT EXISTS detector_state (channel TEXT PRIMARY KEY, failures TEXT NOT NULL, last_burst TEXT)')
        self.db.execute('CREATE TABLE IF NOT EXISTS source_failure_state (channel TEXT NOT NULL, source_ip TEXT NOT NULL, failures TEXT NOT NULL, last_burst TEXT, PRIMARY KEY(channel,source_ip))')

        from .advanced import init
        init(self.db)
        from .policy import migrate
        migrate(self.db)

        self.db.execute('CREATE TABLE IF NOT EXISTS correlation_evidence (channel TEXT NOT NULL,record_id INTEGER NOT NULL,event_id INTEGER NOT NULL, instant_us INTEGER NOT NULL,source_ip TEXT,account_key TEXT,sid TEXT, PRIMARY KEY(channel,record_id))')
        self.db.execute('CREATE INDEX IF NOT EXISTS idx_correlation_ip ON correlation_evidence(channel,event_id,source_ip,account_key,instant_us)')
        self.db.execute('CREATE INDEX IF NOT EXISTS idx_correlation_account_sid ON correlation_evidence(channel,event_id,sid,instant_us)')
        self.db.execute('CREATE TABLE IF NOT EXISTS correlation_emissions (channel TEXT NOT NULL,rule TEXT NOT NULL,entity TEXT NOT NULL, last_record_id INTEGER NOT NULL,PRIMARY KEY(channel,rule,entity))')

        self.db.commit()

    def is_baselined(self):
        return self.db.execute("SELECT 1 FROM notification_meta WHERE key='baseline'").fetchone() is not None

    def baseline(self):
        if self.is_baselined():
            raise RuntimeError('Historical notification baseline already exists; refusing to reset it')
        # Preserve evidence; mark all existing alerts as historical, never send them.
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO notification_meta(key,value) VALUES('baseline', (SELECT COALESCE(MAX(id),0) FROM alerts))")
        return int(self.db.execute("SELECT value FROM notification_meta WHERE key='baseline'").fetchone()[0])

    def channel_pending(self, channel, limit=25):
        row = self.db.execute("SELECT value FROM notification_meta WHERE key='baseline'").fetchone()
        if row is None:
            raise RuntimeError('Run baseline-notifications before sending alerts')
        baseline_id = int(row[0])
        return [(i, Alert(**json.loads(payload))) for i,payload in self.db.execute("SELECT a.id,a.payload FROM alerts a LEFT JOIN notification_state n ON n.alert_id=a.id AND n.channel=? WHERE a.id>? AND (n.status IS NULL OR n.status='failed') ORDER BY a.id LIMIT ?",(channel,baseline_id,limit))]

    def claim_notification(self, channel, lease_seconds=120, now=None):
        """Claim one eligible alert atomically; return (id, Alert, token) or None.

        Unacknowledged leases may be reclaimed after expiry. This is at-least-once
        delivery; SMTP acceptance immediately before a crash can still duplicate.
        """
        import uuid
        if lease_seconds <= 0:
            raise ValueError('lease_seconds must be positive')
        moment = time.time() if now is None else float(now)
        token = uuid.uuid4().hex
        # BEGIN IMMEDIATE serializes competing writers even in rollback mode.
        self.db.execute('BEGIN IMMEDIATE')
        try:
            row = self.db.execute(
                "SELECT value FROM notification_meta WHERE key='baseline'"
            ).fetchone()
            if row is None:
                raise RuntimeError('Run baseline-notifications before sending alerts')
            candidate = self.db.execute(
                "SELECT a.id,a.payload FROM alerts a "
                "LEFT JOIN notification_state n "
                "ON n.alert_id=a.id AND n.channel=? "
                "WHERE a.id>? AND (n.status IS NULL "
                "OR (n.status='failed' AND (n.next_attempt IS NULL OR n.next_attempt <= ?)) "
                "OR (n.status='leased' AND n.lease_until <= ?)) "
                "ORDER BY a.id LIMIT 1",
                (channel, int(row[0]), moment, moment),
            ).fetchone()
            if candidate is None:
                self.db.commit()
                return None
            alert_id, payload = candidate
            self.db.execute(
                "INSERT INTO notification_state "
                "(alert_id,channel,status,attempts,updated_at,lease_owner,lease_until) "
                "VALUES (?,?,'leased',0,?,?,?) "
                "ON CONFLICT(alert_id,channel) DO UPDATE SET "
                "status='leased', updated_at=excluded.updated_at, "
                "lease_owner=excluded.lease_owner, lease_until=excluded.lease_until",
                (alert_id, channel, datetime.now(timezone.utc).isoformat(),
                 token, moment + lease_seconds),
            )
            self.db.commit()
            return alert_id, Alert(**json.loads(payload)), token
        except BaseException:
            self.db.rollback()
            raise

    def finish_notification(self, alert_id, channel, token, error=None, permanent=False,
                            retry_after=None, max_attempts=8):
        """Complete only a claim owned by token, with durable retry scheduling.

        Defaults retain the legacy immediate-retry API for existing callers.
        The SMTP worker supplies retry_after after a transient failure.
        Exceeded retries become 'exhausted' (not silently discarded).
        """
        if permanent and error is None:
            raise ValueError('Permanent failure requires an error')
        if type(max_attempts) is not int or max_attempts < 1:
            raise ValueError('max_attempts must be a positive integer')
        if retry_after is not None:
            import math
            if (type(retry_after) not in (int, float)
                    or not math.isfinite(retry_after) or retry_after < 0):
                raise ValueError('retry_after must be a nonnegative finite timestamp')
            if error is None or permanent:
                raise ValueError('retry_after requires a transient error')
        with self.db:
            row = self.db.execute(
                "SELECT attempts FROM notification_state WHERE alert_id=? AND channel=? "
                "AND status='leased' AND lease_owner=?",
                (alert_id, channel, token),
            ).fetchone()
            if row is None:
                return False
            attempts = row[0] + 1
            status = ('permanent_failed' if permanent else
                      'sent' if error is None else
                      'exhausted' if attempts >= max_attempts else 'failed')
            next_attempt = retry_after if status == 'failed' else None
            updated = self.db.execute(
                "UPDATE notification_state SET status=?, attempts=attempts+1, "
                "last_error=?, updated_at=?, lease_owner=NULL, lease_until=NULL, "
                "next_attempt=? WHERE alert_id=? AND channel=? AND status='leased' "
                "AND lease_owner=?",
                (status, error, datetime.now(timezone.utc).isoformat(), next_attempt,
                 alert_id, channel, token),
            )
            return updated.rowcount == 1

    def channel_result(self, alert_id, channel, error=None):
        with self.db:
            self.db.execute("INSERT INTO notification_state(alert_id,channel,status,attempts,last_error,updated_at) VALUES(?,?,?,1,?,?) ON CONFLICT(alert_id,channel) DO UPDATE SET status=excluded.status,attempts=notification_state.attempts+1,last_error=excluded.last_error,updated_at=excluded.updated_at", (alert_id,channel,'failed' if error else 'sent',error,datetime.now(timezone.utc).isoformat()))

    def channel_counts(self, channel):
        row = self.db.execute("SELECT value FROM notification_meta WHERE key='baseline'").fetchone()
        if row is None: return None
        baseline_id=int(row[0])
        return self.db.execute("SELECT COUNT(*) FROM alerts a LEFT JOIN notification_state n ON n.alert_id=a.id AND n.channel=? WHERE a.id>? AND (n.status IS NULL OR n.status='failed')",(channel,baseline_id)).fetchone()[0]

    def record_channel_check(self, channel, error=None):
        now = datetime.now(timezone.utc).isoformat()
        with self.db:
            self.db.execute(
                "INSERT INTO channel_health VALUES(?,?,?,?) ON CONFLICT(channel) DO UPDATE SET "
                "checked_at=excluded.checked_at, last_success=COALESCE(excluded.last_success, channel_health.last_success), "
                "error=excluded.error",
                (channel, now, now if error is None else None, error))
            self.db.execute(
                "CREATE TABLE IF NOT EXISTS monitor_outages "
                "(channel TEXT PRIMARY KEY, failures INTEGER NOT NULL, started TEXT NOT NULL)"
            )
            row = self.db.execute(
                "SELECT failures, started FROM monitor_outages WHERE channel=?", (channel,)
            ).fetchone()
            if error is not None:
                failures, started = (row[0] + 1, row[1]) if row else (1, now)
                self.db.execute(
                    "INSERT OR REPLACE INTO monitor_outages VALUES (?, ?, ?)",
                    (channel, failures, started)
                )
                if failures == 3:
                    last = self.db.execute(
                        "SELECT last_success FROM channel_health WHERE channel=?", (channel,)
                    ).fetchone()[0]
                    self._insert_alert(Alert(
                        "monitor-outage", "high", f"Cannot read {channel}", now,
                        [{"channel": channel, "started": started, "last_success": last}]
                    ))
            elif row:
                if row[0] >= 3:
                    self._insert_alert(Alert(
                        "monitor-recovery", "info", f"Monitoring restored for {channel}", now,
                        [{"channel": channel, "started": row[1]}]
                    ))
                self.db.execute("DELETE FROM monitor_outages WHERE channel=?", (channel,))


    def cursor(self, channel: str) -> int:
        row = self.db.execute('SELECT record_id FROM cursor WHERE channel=?', (channel,)).fetchone()
        return row[0] if row else 0

    def reconcile_log_bounds(self, channel, expected_cursor, oldest, newest):
        """Record a gap or reset the cursor atomically; never silently treat it healthy.

        The bounds are unfiltered. A gap is possible evidence loss, not proof that
        a matching security event was lost. Returns 'reset', 'gap', 'ok' or 'stale'.
        """
        if oldest is None or newest is None:
            return 'ok'  # Empty log cannot establish its previous generation.
        if not (0 <= oldest <= newest):
            raise ValueError('Invalid event-log bounds')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            actual = self.cursor(channel)
            if actual != expected_cursor:
                self.db.commit()
                return 'stale'
            reset = actual > 0 and newest < actual
            gap = actual > 0 and oldest > actual + 1
            if not reset and not gap:
                self.db.commit()
                return 'ok'
            kind = 'reset' if reset else 'retention-gap'
            now = datetime.now(timezone.utc).isoformat()
            inserted = self.db.execute(
                'INSERT OR IGNORE INTO log_discontinuities VALUES (?,?,?,?,?,?)',
                (channel, kind, actual, oldest, newest, now)
            ).rowcount
            if inserted:
                self._insert_alert(Alert(
                    'monitor-log-discontinuity', 'critical' if reset else 'high',
                    f'Event log {kind} detected: {channel}', now,
                    [{'channel': channel, 'kind': kind, 'previous_cursor': actual,
                      'oldest_record': oldest, 'newest_record': newest,
                      'note': 'Previously deleted or overwritten events cannot be recovered locally.'}]
                ))
            if reset:
                self.db.execute("DELETE FROM sf_context WHERE channel=?", (channel,))
                # All cursor/history changes commit with the incident marker.
                self.db.execute('UPDATE cursor SET record_id=0 WHERE channel=?', (channel,))
                self.db.execute('DELETE FROM detector_state WHERE channel=?', (channel,))
                self.db.execute('DELETE FROM source_failure_state WHERE channel=?', (channel,))
                self.db.execute('DELETE FROM sf_adv_failures WHERE channel=?', (channel,))
                self.db.execute('DELETE FROM sf_adv_emission WHERE channel=?', (channel,))
                self.db.execute('DELETE FROM correlation_evidence WHERE channel=?', (channel,))
                self.db.execute('DELETE FROM correlation_emissions WHERE channel=?', (channel,))
            self.db.commit()
            return kind if not reset else 'reset'
        except BaseException:
            self.db.rollback()
            raise

    def advance(self, channel: str, record_id: int):
        self.db.execute('INSERT INTO cursor(channel,record_id) VALUES(?,?) ON CONFLICT(channel) DO UPDATE SET record_id=max(record_id,excluded.record_id)', (channel, record_id))
        self.db.commit()

    def save_alert(self, alert: Alert):
        # Commit evidence and its email decision together, even with two writers.
        with self.db:
            return self._insert_alert(alert)

    def _insert_alert(self, alert):
        cur = self.db.execute('INSERT INTO alerts(timestamp,severity,rule,payload) VALUES(?,?,?,?)',
                              (alert.timestamp, alert.severity, alert.rule, json.dumps(asdict(alert))))
        alert_id = cur.lastrowid
        if alert.rule == 'event-5007' and alert.evidence and self.is_baselined():
            message = alert.evidence[0].get('message', '')
            if message:
                self._group_config_email(alert_id, message)
        return alert_id

    def ingest_batch(self, channel, events, detector):
        """Commit alerts, correlation history and cursor together for one channel."""
        if not events:
            return []
        alerts = []
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            cursor = self.cursor(channel)
            row = self.db.execute(
                'SELECT failures,last_burst FROM detector_state WHERE channel=?',
                (channel,)).fetchone()
            # Restore committed history on every batch, including after rollback
            # or when another scanner committed while this one was fetching.
            detector.failures[channel] = deque(datetime.fromisoformat(value)
                for value in json.loads(row[0])) if row else deque()
            detector.last_burst.pop(channel, None)
            if row and row[1]:
                detector.last_burst[channel] = datetime.fromisoformat(row[1])
            changed_history = False
            # Restore per-IP state independently of legacy aggregate history.
            detector.source_failures.clear()
            detector.source_last_burst.clear()
            for ip, history, burst in self.db.execute(
                    'SELECT source_ip,failures,last_burst FROM source_failure_state WHERE channel=?',
                    (channel,)):
                detector.source_failures[(channel, ip)] = deque(
                    datetime.fromisoformat(t) for t in json.loads(history))
                if burst:
                    detector.source_last_burst[(channel, ip)] = datetime.fromisoformat(burst)
            changed_sources = set()
            for event in events:
                if event.record_id <= cursor:
                    continue
                if event.channel != channel:
                    raise ValueError(f'Unexpected event channel: {event.channel}')
                new_alerts = detector.process(event)

                from .advanced import detect
                advanced_alerts = detect(self.db, event, detector.threshold, detector.window.total_seconds()/60)
                # Keep the legacy alert identity and avoid duplicate notifications.
                legacy = next((a for a in new_alerts if a.rule == 'event-4625-source'), None)
                for finding in advanced_alerts:
                    if legacy is not None and finding.rule.startswith('correlation-'):
                        legacy.evidence[0].setdefault('correlations', []).append({
                            'rule': finding.rule, 'title': finding.title,
                            **{k: finding.evidence[0][k] for k in ('rule_id','attack_id','matched_count','window_minutes')}})
                    else:
                        new_alerts.append(finding)

                new_alerts.extend(self._correlate_event(event, detector))
                from .policy import detect as structured
                for detail in structured(self.db,event,detector.policy,int(detector.window.total_seconds())):
                    if legacy and detail.rule == 'context-burst':
                        legacy.evidence[0].setdefault('correlations', []).append(
                            dict(rule=detail.rule, title=detail.title, **detail.evidence[0]))
                    else:
                        new_alerts.append(detail)

                for alert in new_alerts:
                    key = (event.detection_id or '').strip().lower()
                    if key and event.event_id == 1116:
                        self.db.execute('INSERT OR REPLACE INTO defender_detections VALUES (?, ?, ?)',
                                        (key, event.record_id, event.timestamp))
                    elif key and event.event_id in (1117, 1118):
                        prior = self.db.execute(
                            'SELECT record_id, observed FROM defender_detections WHERE detection_id=? AND record_id < ?',
                            (key, event.record_id)).fetchone()
                        if prior:
                            alert.evidence[0].update(detected_record=prior[0], detected_at=prior[1])
                    if alert.rule == 'event-4625-source':
                        from .attribution import safe_source_ip
                        source = safe_source_ip(
                            alert.evidence[0].get('source_ip')
                        )
                        observed = datetime.fromisoformat(
                            alert.timestamp.replace('Z', '+00:00')
                        )
                        if observed.tzinfo is None:
                            observed = observed.replace(tzinfo=timezone.utc)
                        cutoff = observed - timedelta(hours=24)
                        prior = 0
                        for (payload,) in self.db.execute(
                            "SELECT payload FROM alerts "
                            "WHERE rule='event-4625-source' "
                            "AND timestamp >= ? AND timestamp < ?",
                            (cutoff.isoformat(), observed.isoformat())
                        ):
                            saved = json.loads(payload)
                            detail = (saved.get('evidence') or [{}])[0]
                            if safe_source_ip(detail.get('source_ip')) == source:
                                prior += 1
                        alert.evidence[0]['recurrence_windows'] = prior + 1
                    self._insert_alert(alert)
                alerts.extend(new_alerts)
                if event.event_id == 4625:
                    if event.source_ip:
                        from .attribution import safe_source_ip
                        public_source = safe_source_ip(event.source_ip)
                        if public_source:
                            changed_sources.add(public_source)
                    else:
                        changed_history = True
                cursor = event.record_id
            if changed_history:
                burst = detector.last_burst.get(channel)
                history = [value.isoformat() for value in detector.failures[channel]]
                self.db.execute('INSERT OR REPLACE INTO detector_state VALUES(?,?,?)',
                                (channel, json.dumps(history), burst.isoformat() if burst else None))
            for ip in changed_sources:
                key = (channel, ip)
                burst = detector.source_last_burst.get(key)
                history = [t.isoformat() for t in detector.source_failures[key]]
                self.db.execute('INSERT OR REPLACE INTO source_failure_state VALUES(?,?,?,?)',
                                (channel, ip, json.dumps(history), burst.isoformat() if burst else None))
            self.db.execute('INSERT OR REPLACE INTO cursor VALUES(?,?)', (channel, cursor))
        return alerts

    def _correlate_event(self, event, detector):
        """Persist advisory multi-event correlations inside the ingestion transaction.

        These detections never authorize automatic blocking or remediation.
        Source/IP attribution is intentionally conservative and public-IPv4-only;
        a workstation name can independently link advisory sign-in evidence.
        """
        import re
        from .attribution import safe_source_ip

        if event.channel != 'Security' or event.event_id not in (4625, 4624, 4720, 4728, 4732):
            return []
        now = datetime.fromisoformat(event.timestamp.replace('Z', '+00:00'))
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        instant = int(now.timestamp() * 1000000)
        window = int(detector.window.total_seconds() * 1000000)
        cutoff = instant - window
        self.db.execute('DELETE FROM correlation_evidence WHERE channel=? AND instant_us<?',
                        (event.channel, instant - max(window * 2, 24 * 3600 * 1000000)))

        def normalized_account():
            user = (event.target_username or '').strip()
            if not user or user == '-':
                return None
            domain = (event.target_domain or '').strip()
            return ((domain + chr(92) + user) if domain else user).casefold()

        ip = safe_source_ip(event.source_ip)
        workstation = (event.workstation_name or '').strip().casefold()
        source_key = ip
        if not ip and re.fullmatch(r'[a-z0-9][a-z0-9._-]{0,127}', workstation):
            source_key = 'workstation:' + workstation
        account = normalized_account()
        if event.event_id == 4625:
            if source_key and account:
                self.db.execute(
                    'INSERT OR IGNORE INTO correlation_evidence '
                    '(channel,record_id,event_id,instant_us,source_ip,account_key,sid) '
                    'VALUES(?,?,?,?,?,?,NULL)',
                    (event.channel, event.record_id, event.event_id, instant, source_key, account))
            return []

        if event.event_id == 4720:
            sid = (event.target_sid or '').strip()
            if re.fullmatch(r'S-[0-9]+(?:-[0-9]+){2,}', sid):
                self.db.execute(
                    'INSERT OR IGNORE INTO correlation_evidence '
                    '(channel,record_id,event_id,instant_us,source_ip,account_key,sid) '
                    'VALUES(?,?,?,?,NULL,NULL,?)',
                    (event.channel, event.record_id, event.event_id, instant, sid))
            return []

        if event.event_id == 4624:
            if not source_key or not account:
                return []
            entity = source_key + '|' + account
            previous = self.db.execute(
                'SELECT last_record_id FROM correlation_emissions '
                'WHERE channel=? AND rule=? AND entity=?',
                (event.channel, 'correlation-logon-success', entity)).fetchone()
            last_used = previous[0] if previous else 0
            count, latest, earliest = self.db.execute(
                'SELECT COUNT(*),MAX(record_id),MIN(instant_us) FROM correlation_evidence '
                'WHERE channel=? AND event_id=4625 AND source_ip=? AND account_key=? '
                'AND instant_us BETWEEN ? AND ? AND record_id>? AND record_id<?',
                (event.channel, source_key, account, cutoff, instant, last_used, event.record_id)
            ).fetchone()
            if count < detector.threshold:
                return []
            self.db.execute(
                'INSERT INTO correlation_emissions(channel,rule,entity,last_record_id) '
                'VALUES(?,?,?,?) ON CONFLICT(channel,rule,entity) DO UPDATE SET '
                'last_record_id=excluded.last_record_id',
                (event.channel, 'correlation-logon-success', entity, latest))
            detail = asdict(event)
            detail.update(correlation_source_kind="public_ip" if ip else "workstation",
                          matched_failure_count=count, last_failure_record_id=latest,
                          first_failure_at=datetime.fromtimestamp(
                              earliest / 1000000, timezone.utc).isoformat(),
                          correlation_window_minutes=int(detector.window.total_seconds() / 60),
                          attack_id='T1110',
                          interpretation='Possible brute force followed by successful authentication')
            return [Alert('correlation-logon-success', 'high',
                          'Repeated failures followed by a success for the same account and source',
                          event.timestamp, [detail])]

        member = (event.member_sid or '').strip()
        group = (event.target_sid or '').strip()
        # 544 = BUILTIN\Administrators; 512 = Domain Admins;
        # 519 = Enterprise Admins. Only these well-known RID patterns are accepted.
        privileged = (group == 'S-1-5-32-544' or bool(re.fullmatch(
            r'S-1-5-21-[0-9]+-[0-9]+-[0-9]+-(?:512|519)', group)))
        if not (member and privileged and re.fullmatch(r'S-[0-9]+(?:-[0-9]+){2,}', member)):
            return []
        created = self.db.execute(
            'SELECT record_id,instant_us FROM correlation_evidence '
            'WHERE channel=? AND event_id=4720 AND sid=? '
            'AND instant_us BETWEEN ? AND ? AND record_id<? '
            'ORDER BY instant_us DESC LIMIT 1',
            (event.channel, member, cutoff, instant, event.record_id)).fetchone()
        if not created:
            return []
        detail = asdict(event)
        detail.update(created_record_id=created[0],
                      created_at=datetime.fromtimestamp(
                          created[1] / 1000000, timezone.utc).isoformat(),
                      matched_member_sid=member, privileged_group_sid=group,
                      attack_id='T1098',
                      interpretation='Recently created account added to a privileged security group')
        return [Alert('correlation-new-privileged-account', 'high',
                      'New account added to privileged group', event.timestamp, [detail])]

    def _group_config_email(self, alert_id, message):
        # Only group identical Defender messages. Changed values get their own mail.
        now = time.time()
        fingerprint = hashlib.sha256(message.encode('utf-8')).hexdigest()
        self.db.execute('DELETE FROM emailed_config_changes WHERE queued_at <= ? OR queued_at > ?',
                        (now - 3600, now))
        first = self.db.execute('INSERT OR IGNORE INTO emailed_config_changes VALUES (?, ?)',
                                (fingerprint, now))
        if first.rowcount == 0:
            self.db.execute(
                "INSERT INTO notification_state(alert_id,channel,status,attempts,updated_at) "
                "VALUES (?,'email','grouped',0,?)",
                (alert_id, datetime.now(timezone.utc).isoformat()))

    def pending(self, limit=25):
        return [(i, Alert(**json.loads(payload))) for i, payload in self.db.execute(
            'SELECT a.id,a.payload FROM alerts a LEFT JOIN delivery d ON d.alert_id=a.id WHERE d.sent_at IS NULL ORDER BY a.id LIMIT ?', (limit,))]

    def delivery_result(self, alert_id, error=None):
        self.db.execute('INSERT INTO delivery(alert_id,sent_at,attempts,last_error) VALUES(?,?,1,?) '
                        'ON CONFLICT(alert_id) DO UPDATE SET sent_at=excluded.sent_at, attempts=delivery.attempts+1,last_error=excluded.last_error',
                        (alert_id, datetime.now(timezone.utc).isoformat() if error is None else None, error))
        self.db.commit()

    def counts(self):
        alerts = self.db.execute('SELECT COUNT(*) FROM alerts').fetchone()[0]
        pending = self.db.execute('SELECT COUNT(*) FROM alerts a LEFT JOIN delivery d ON d.alert_id=a.id WHERE d.sent_at IS NULL').fetchone()[0]
        return alerts, pending

class Detector:
    def __init__(self, threshold: int = 5, window_minutes: int = 10, *, policy_path=None):
        from .policy import load
        self.policy = load(policy_path) if policy_path else load()
        self.threshold = threshold
        self.window = timedelta(minutes=window_minutes)
        self.failures = defaultdict(deque)
        self.last_burst = {}
        self.source_failures = defaultdict(deque)
        self.source_last_burst = {}

    def process(self, event: Event) -> list[Alert]:
        if event.event_id not in RULES:
            return []
        severity, title = RULES[event.event_id]
        now = datetime.fromisoformat(event.timestamp.replace('Z', '+00:00'))
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        evidence = [asdict(event)]
        # Common Defender UI toggles and internal hash changes are noisy and not
        # evidence of compromise. Preserve raw events in Windows logs.
        if event.event_id == 5007 and any(x in event.message for x in
                ('ToastOrSsoTrigger', 'WdConfigHash')):
            return []
        if event.event_id == 4624:
            return []  # high-volume successful logons need enrichment before alerting
        if event.event_id == 4625:
            # Correlate attributable public IPv4 failures separately. Never
            # mix different sources or unattributed failures into an IP burst.
            if event.source_ip:
                from .attribution import safe_source_ip
                ip = safe_source_ip(event.source_ip)
                if not ip:
                    return []  # invalid/private/ambiguous IP cannot trigger an IP alert
                key = (event.channel, ip)
                q = self.source_failures[key]
                q.append(now)
                while q and now - q[0] > self.window:
                    q.popleft()
                if len(q) < self.threshold:
                    return []
                last = self.source_last_burst.get(key)
                if last and now - last < self.window:
                    return []
                self.source_last_burst[key] = now
                evidence[0]['first_failure_at'] = q[0].isoformat()
                evidence[0]['failure_count'] = len(q)
                evidence[0]['window_minutes'] = int(self.window.total_seconds() / 60)
                return [Alert('event-4625-source', 'high',
                    f'{len(q)} failed logons from {ip} in {int(self.window.total_seconds()/60)} minutes',
                    event.timestamp, evidence)]
            # Preserve historical unattributed alerts for compatibility,
            # but these must never be used for automatic firewall blocking.
            q = self.failures[event.channel]
            q.append(now)
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) < self.threshold:
                return []
            last = self.last_burst.get(event.channel)
            if last and now - last < self.window:
                return []
            self.last_burst[event.channel] = now
            evidence[0]['first_failure_at'] = q[0].isoformat()
            severity, title = 'high', f'{len(q)} failed logons in {int(self.window.total_seconds()/60)} minutes'
        return [Alert(f'event-{event.event_id}', severity, title, event.timestamp, evidence)]
