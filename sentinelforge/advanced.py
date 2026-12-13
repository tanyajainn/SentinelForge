"""Additional conservative, persistent detection rules for SentinelForge.

All events remain advisory. This module never performs active response.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
import re
import ipaddress

from .core import Alert, Event
from .attribution import safe_source_ip

RULE_META = {
    'internal-account-failures': ('SF-103', 'T1110.001', 'medium'),
    'internal-password-spray': ('SF-104', 'T1110.003', 'medium'),
    'correlation-account-failures': ('SF-101', 'T1110.001', 'high'),
    'correlation-password-spray': ('SF-102', 'T1110.003', 'high'),
    'process-suspicious-parent': ('SF-201', 'T1059.001', 'high'),
    'process-shadow-deletion': ('SF-202', 'T1490', 'high'),
    'powershell-obfuscated': ('SF-301', 'T1027', 'medium'),
    'powershell-download-execute': ('SF-302', 'T1059.001', 'high'),
    'defender-exclusion-change': ('SF-401', 'T1562.001', 'high'),
}

OFFICE = re.compile(r'(?i)(?:^|[\\/])(?:winword|excel|powerpnt|outlook)\.exe$')
SHELL = re.compile(r'(?i)(?:^|[\\/])(?:powershell|pwsh|cmd|wscript|cscript)\.exe$')
SHADOW = re.compile(r'(?i)\bvssadmin(?:\.exe)?\s+delete\s+shadows\b|\bwmic(?:\.exe)?\s+shadowcopy\s+delete\b')
DOWNLOAD = re.compile(r'(?i)\b(?:DownloadString|DownloadData|Invoke-WebRequest|Invoke-RestMethod)\b')
EXECUTE = re.compile(r'(?i)\b(?:Invoke-Expression|IEX)\b|\|\s*(?:iex|Invoke-Expression)\b')
AMSI = re.compile(r'(?i)\bAmsiUtils\b')
OBFUSCATION = re.compile(r'(?i)\bFromBase64String\s*\(|(?:-enc|-encodedcommand)\s+[a-zA-Z0-9+/=]{12,}')
DEFENDER_EXCLUSION = re.compile(r'(?i)(?:Exclusions\\(?:Paths|Extensions|Processes)|\\Exclusions\\)')


def _instant(event):
    dt = datetime.fromisoformat(event.timestamp.replace('Z', '+00:00'))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp() * 1_000_000)


def _account(event):
    user = (event.target_username or '').strip()
    if not user or user == '-' or user.endswith('$'):
        return None
    domain = (event.target_domain or '').strip()
    return (domain + '\\' + user if domain and domain != '-' else user).casefold()


def _make(rule, title, event, **extra):
    code, attack, severity = RULE_META[rule]
    evidence = asdict(event)
    evidence.update(rule_id=code, attack_id=attack, **extra)
    return Alert(rule, severity, title, event.timestamp, [evidence])


def init(db):
    db.execute('CREATE TABLE IF NOT EXISTS sf_adv_failures('
               'channel TEXT NOT NULL, record_id INTEGER NOT NULL, instant_us INTEGER NOT NULL,'
               'source TEXT NOT NULL, account TEXT NOT NULL, '
               'PRIMARY KEY(channel, record_id))')
    db.execute('CREATE INDEX IF NOT EXISTS sf_adv_by_account ON '
               'sf_adv_failures(channel,source,account,instant_us)')
    db.execute('CREATE TABLE IF NOT EXISTS sf_adv_emission('
               'rule TEXT NOT NULL, channel TEXT NOT NULL, source TEXT NOT NULL, '
               'entity TEXT NOT NULL, last_record INTEGER NOT NULL, '
               'PRIMARY KEY(rule,channel,source,entity))')


def internal_source(value):
    try:
        addr = ipaddress.IPv4Address(value)
    except (ValueError, TypeError):
        return None
    if any(addr in ipaddress.IPv4Network(net) for net in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')):
        return str(addr)
    return None


RULE_META.update({
    'distributed-account-failures': ('SF-105', 'T1110.001', 'medium'),
    'slow-account-failures': ('SF-106', 'T1110.001', 'medium'),
    'ipv6-account-failures': ('SF-107', 'T1110.001', 'medium'),
    'ipv6-password-spray': ('SF-108', 'T1110.003', 'medium'),
})


def ipv6_source(value):
    if not isinstance(value, str) or '%' in value:
        return None
    try:
        addr = ipaddress.IPv6Address(value.strip())
    except ValueError:
        return None
    if addr.ipv4_mapped or addr.is_multicast or addr.is_loopback or addr.is_link_local or addr.is_unspecified:
        return None
    if addr.is_global or addr in ipaddress.IPv6Network('fc00::/7'):
        return str(addr)
    return None


def extended_account_rules(db, event, account, source, when, threshold, window_minutes):
    # Reuse existing persistent history and reset-aware emission table.
    latest = db.execute('SELECT MAX(instant_us) FROM sf_adv_failures WHERE channel=?',
                        (event.channel,)).fetchone()[0]
    if latest is not None and when < latest - 300_000_000:
        return []  # Do not assert extended correlations on substantially late events.
    findings = []
    for rule, minutes, minimum, sources, span in (
        ('distributed-account-failures', window_minutes, threshold, 3, 0),
        ('slow-account-failures', 360, max(12, threshold * 2), 1, window_minutes * 60_000_000),
    ):
        last = db.execute('SELECT last_record FROM sf_adv_emission WHERE rule=? AND channel=? AND source=? AND entity=?',
                          (rule, event.channel, '*', account)).fetchone()
        count, distinct, first, end, record = db.execute(
            'SELECT COUNT(*), COUNT(DISTINCT source), MIN(instant_us), MAX(instant_us), MAX(record_id) '
            'FROM sf_adv_failures WHERE channel=? AND account=? AND instant_us BETWEEN ? AND ? AND record_id>?',
            (event.channel, account, when-int(minutes*60_000_000), when, last[0] if last else -1)).fetchone()
        if count < minimum or distinct < sources or end-first < span:
            continue
        db.execute('INSERT OR REPLACE INTO sf_adv_emission VALUES(?,?,?,?,?)',
                   (rule, event.channel, '*', account, record))
        findings.append(_make(rule, 'Possible distributed authentication failures' if sources > 1 else 'Possible prolonged authentication failures',
                              event, matched_count=count, distinct_sources=distinct, window_minutes=minutes))
    return findings


def detect(db, event: Event, threshold=5, window_minutes=10):
    """Return new alerts; call inside Store.ingest_batch's SQLite transaction.

    Thresholds are configurable but are not claims of attack certainty.
    Correlations are isolated per channel and record ID; history survives restart.
    RFC1918 sources receive separate advisory rules; no response eligibility.
    """
    if event.event_id == 4625 and event.channel == 'Security':
        source = safe_source_ip(event.source_ip)
        internal = not source
        source = source or internal_source(event.source_ip) or ipv6_source(event.source_ip)
        ipv6 = bool(source and ":" in source)
        account = _account(event)
        if not source or not account:
            return []
        when = _instant(event)
        cutoff = when - int(window_minutes * 60 * 1_000_000)
        db.execute('DELETE FROM sf_adv_failures WHERE instant_us < ?', (when - 86_400_000_000,))
        db.execute('INSERT OR IGNORE INTO sf_adv_failures VALUES(?,?,?,?,?)',
                   (event.channel, event.record_id, when, source, account))
        alerts = []
        cases = [
            ('ipv6-account-failures' if ipv6 else ('internal-account-failures' if internal else 'correlation-account-failures'), account,
             "COUNT(*)", "AND account=?", (account,),
             f'Repeated authentication failures for {account} from {source}'),
            ('ipv6-password-spray' if ipv6 else ('internal-password-spray' if internal else 'correlation-password-spray'), '*',
             "COUNT(DISTINCT account)", "", (),
             f'Possible password spray: distinct accounts targeted from {source}'),
        ]
        for rule, entity, aggregate, additional, params, title in cases:
            count, last_record = db.execute(
                f'SELECT {aggregate}, MAX(record_id) FROM sf_adv_failures '
                f'WHERE channel=? AND source=? AND instant_us BETWEEN ? AND ? {additional}',
                (event.channel, source, cutoff, when, *params)).fetchone()
            if count < threshold:
                continue
            last = db.execute('SELECT last_record FROM sf_adv_emission '
                              'WHERE rule=? AND channel=? AND source=? AND entity=?',
                              (rule, event.channel, source, entity)).fetchone()
            # Only emit after threshold newly observed records since previous emission.
            if last:
                new_count = db.execute(
                    ('SELECT ' + ('COUNT(DISTINCT account)' if rule.endswith('password-spray') else 'COUNT(*)') + ' FROM sf_adv_failures WHERE channel=? AND source=? '
                    'AND instant_us BETWEEN ? AND ? AND record_id>? '
                    + additional),
                    (event.channel, source, cutoff, when, last[0], *params)).fetchone()[0]
                if new_count < threshold:
                    continue
            db.execute('INSERT INTO sf_adv_emission VALUES(?,?,?,?,?) '
                       'ON CONFLICT(rule,channel,source,entity) DO UPDATE SET last_record=excluded.last_record',
                       (rule, event.channel, source, entity, last_record))
            alerts.append(_make(rule, title, event, source_ip=source,
                                matched_count=count, window_minutes=window_minutes))
        return alerts + extended_account_rules(db, event, account, source, when, threshold, window_minutes)

    if event.event_id == 4688 and event.channel == 'Security':
        parent = event.parent_process or ''
        child = event.process_name or ''
        cmd = event.command_line or ''
        findings = []
        if OFFICE.search(parent) and SHELL.search(child):
            findings.append(_make('process-suspicious-parent',
                                  'Office application launched a scripting shell', event))
        if SHADOW.search(cmd):
            findings.append(_make('process-shadow-deletion',
                                  'Process command requests shadow-copy deletion', event))
        return findings

    if event.event_id == 4104 and event.channel == 'Microsoft-Windows-PowerShell/Operational':
        body = event.script_block or event.message or ''
        if DOWNLOAD.search(body) and EXECUTE.search(body):
            return [_make('powershell-download-execute',
                          'PowerShell download and expression execution pattern', event)]
        if AMSI.search(body) or OBFUSCATION.search(body):
            return [_make('powershell-obfuscated',
                          'PowerShell suspicious obfuscation or AMSI reference', event)]
        return []

    if event.event_id == 5007 and event.channel == 'Microsoft-Windows-Windows Defender/Operational':
        changes = event.message or ''
        if DEFENDER_EXCLUSION.search(changes):
            return [_make('defender-exclusion-change',
                          'Defender exclusion configuration change', event)]
    return []
