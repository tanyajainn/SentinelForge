from __future__ import annotations
import argparse
import json
import os
import platform
import sys
import time
import getpass
import shutil
import subprocess
import traceback
import contextlib
from datetime import datetime, timezone
from dataclasses import asdict
from pathlib import Path
from .core import Store, Detector, Event, Alert
from .windows import CHANNELS, fetch
from .notify import notify_ntfy
from .channels import enabled_channels, check_config, send


def deliver(store, url, token, max_deliveries=25):
    if not url:
        return
    for alert_id, alert in store.pending(max_deliveries):
        try:
            notify_ntfy(alert, url, token)
            store.delivery_result(alert_id)
            print(f'NOTIFIED alert #{alert_id}', flush=True)
        except Exception as exc:
            store.delivery_result(alert_id, str(exc)[:400])
            print(f'NOTIFICATION FAILED alert #{alert_id}: {exc}', file=sys.stderr, flush=True)
            break  # avoid hammering the endpoint during an outage


def scan(store, detector, max_events, quiet=False):
    failed = []
    count = 0
    for channel in CHANNELS:
        cursor = store.cursor(channel)
        try:
            events = fetch(channel, cursor, max_events=max_events)
            oldest = getattr(events, 'oldest', None)
            newest = getattr(events, 'newest', None)
            if oldest is not None and newest is not None:
                # Re-read from zero before resetting cursor: the initial query
                # filtered out records smaller than the saved high-water mark.
                if cursor > 0 and newest < cursor:
                    recovery = fetch(channel, 0, max_events=max_events)
                    # Fail closed if log changed again during our two queries.
                    if getattr(recovery, 'newest', None) is None:
                        raise RuntimeError('Log bounds unavailable during reset recovery')
                    if recovery.newest < newest:
                        raise RuntimeError('Log changed again during reset recovery')
                    action = store.reconcile_log_bounds(
                        channel, cursor, recovery.oldest, recovery.newest)
                    if action == 'stale':
                        raise RuntimeError('Cursor changed during reset recovery; retry scan')
                    events = recovery
                    # Detector will reload persisted history, which was reset.
                else:
                    action = store.reconcile_log_bounds(channel, cursor, oldest, newest)
                    if action == 'stale':
                        raise RuntimeError('Cursor changed during log-bound check; retry scan')
            alerts = store.ingest_batch(channel, events, detector)
        except Exception as exc:
            reason = 'access denied' if str(exc).lower() == 'access denied' else type(exc).__name__
            store.record_channel_check(channel, reason)
            failed.append(channel)
            print(f'ERROR {channel}: {type(exc).__name__}', file=sys.stderr, flush=True)
            continue
        store.record_channel_check(channel)
        if len(events) == max_events:
            print(f'INFO {channel}: reached {max_events} event cap; remaining matching events will be read in subsequent scans', file=sys.stderr)
        count += len(alerts)
        if not quiet:
            for alert in alerts:
                print(json.dumps(asdict(alert)), flush=True)
    return count, failed


def config_path():
    return Path.home() / 'SentinelForgeData' / 'notifications.json'

def load_config():
    path=config_path()
    if not path.exists():
        return None
    config = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(config, dict):
        raise ValueError('Expected a JSON object in notifications.json')
    return config


TASK_NAME = 'SentinelForge Security Monitor'
SERVICE = 'SentinelForge-Gmail'


def _powershell(script):
    child_env = {key: value for key, value in os.environ.items()
                 if key.upper() not in ('SENTINELFORGE_GMAIL_APP_PASSWORD', 'SENTINELFORGE_GMAIL_FROM')}
    result = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', script],
                            env=child_env, capture_output=True, text=True, timeout=45,
                            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    if result.returncode:
        raise RuntimeError((result.stderr or result.stdout).strip() or 'Windows Task Scheduler failed')
    return result.stdout.strip()


def _task_command(command):
    name = TASK_NAME.replace("'", "''")
    return _powershell(f"{command} -TaskName '{name}' -ErrorAction Stop")


def load_gmail_credentials(config):
    """Return (sender, secret) from the OS keyring without exporting it.

    The calling code must pass the tuple directly to SMTP and never log it.
    """
    if not config or config.get('mode') != 'email':
        return None
    sender = str(config.get('gmail_from') or '').strip()
    if not sender:
        return None
    try:
        import keyring
        password = keyring.get_password(SERVICE, sender)
    except Exception as exc:
        print(f'Gmail credential lookup failed: {type(exc).__name__}', file=sys.stderr, flush=True)
        return None
    return (sender, password) if password else None


def setup():
    if os.name != 'nt':
        raise SystemExit('Setup requires Windows.')
    if not getattr(sys, 'frozen', False):
        raise SystemExit('Portable setup requires the packaged SentinelForge.exe and SentinelForgeAgent.exe.')
    import ctypes
    if ctypes.windll.shell32.IsUserAnAdmin():
        raise SystemExit('Run first-time setup from a normal PowerShell window.')
    source = Path(sys.executable).resolve()
    agent_source = source.with_name('SentinelForgeAgent.exe')
    if not agent_source.is_file():
        raise SystemExit('SentinelForgeAgent.exe is missing. Extract both executables from the release ZIP.')
    existing = _powershell("Get-ScheduledTask -TaskName 'SentinelForge Security Monitor' "
                           "-ErrorAction SilentlyContinue | Select-Object -ExpandProperty TaskName; exit 0")
    if existing:
        raise SystemExit('Task already installed. Use update-installed.ps1 for this installation.')
    import keyring
    print('SentinelForge first-time setup (Windows user account)')
    recipient = input('Security alert recipient email: ').strip()
    sender = input('Sending Gmail address: ').strip()
    if not recipient or '@' not in recipient or not sender.lower().endswith('@gmail.com'):
        raise SystemExit('A valid recipient and Gmail sender are required.')
    password = getpass.getpass('Gmail App Password (hidden; stored in Windows Credential Manager): ').replace(' ', '')
    if not password:
        raise SystemExit('Gmail App Password is required.')
    keyring.set_password(SERVICE, sender, password)
    # Never save or print the password; the agent retrieves it under the same Windows account.
    data = config_path().parent
    data.mkdir(parents=True, exist_ok=True)
    config_path().write_text(json.dumps({'mode': 'email', 'email_to': recipient,
                                        'gmail_from': sender}, indent=2), encoding='utf-8')
    target = Path(os.environ['LOCALAPPDATA']) / 'SentinelForge' / 'bin'
    target.mkdir(parents=True, exist_ok=True)
    installed_exe = target / 'SentinelForge.exe'
    installed_agent = target / 'SentinelForgeAgent.exe'
    if source != installed_exe.resolve():
        shutil.copy2(source, installed_exe)
    if agent_source != installed_agent.resolve():
        shutil.copy2(agent_source, installed_agent)
    store = Store(str(data / 'events.sqlite3'))
    if not store.is_baselined():
        count = store.baseline()
        print(f'Historical alerts excluded from email (through #{count}).')
    store.db.close()
    # Register a user-scoped, persistent task without embedding any credentials.
    # Quoted paths are encoded as PowerShell single-quoted literals.
    exe_path = str(installed_agent).replace("'", "''")
    user = (os.environ.get('USERDOMAIN', '') + '\\' + os.environ.get('USERNAME', '')).replace("'", "''")
    task = TASK_NAME.replace("'", "''")
    script = f"""$ErrorActionPreference='Stop'
$action=New-ScheduledTaskAction -Execute '{exe_path}'
$trigger=New-ScheduledTaskTrigger -AtLogOn -User '{user}'
$settings=New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
$principal=New-ScheduledTaskPrincipal -UserId '{user}' -LogonType Interactive -RunLevel Limited
Register-ScheduledTask -TaskName '{task}' -Principal $principal -Action $action -Trigger $trigger -Settings $settings -Description 'SentinelForge local Windows security monitoring' -Force | Out-Null
Start-ScheduledTask -TaskName '{task}'
"""
    try:
        _powershell(script)
    except Exception as exc:
        print('Configuration saved, but automatic startup could not be installed:', exc, file=sys.stderr)
        raise SystemExit(2)
    print('Installed successfully. Monitoring runs in the background at login.')
    print('Use SentinelForge.exe status to check operation.')


def agent():
    if os.name != 'nt':
        raise SystemExit('The agent requires Windows.')
    data = config_path().parent
    data.mkdir(parents=True, exist_ok=True)
    from .maintenance import rotate, snapshot
    from .health import check
    from threading import Event as Stop
    import signal
    stop = Stop()
    def shutdown(*_):
        stop.set()
    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)
    detector = Detector(threshold=5)
    store = Store(str(data / 'events.sqlite3'))
    next_backup = next_check = failures = 0
    try:
        while not stop.is_set():
            log = data / 'monitor.log'
            rotate(log)
            with log.open('a', encoding='utf-8', buffering=1) as output:
                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                    try:
                        count, failed = scan(store, detector, 500, quiet=True)
                        print(f'Scan complete: {count} alerts, {len(failed)} failed channels', flush=True)
                        deliver_configured_email(store)
                        from .routes import tick as route_tick
                        route_tick(store)
                        if time.monotonic() >= next_check:
                            next_check = time.monotonic()+900
                            health = check(data)
                            store.record_channel_check('agent-preflight', None if health['healthy'] else 'Monitoring degraded')
                        if os.getenv('SF_DAILY_BACKUP') == '1' and time.monotonic()>=next_backup:
                            next_backup = time.monotonic()+86400
                            snapshot(store.db,data/'snapshots')
                        try:
                            from .endpoint_upload import tick
                            tick(store.db, data / "enterprise.json")
                        except Exception as exc:
                            print(f"Enterprise upload paused: {type(exc).__name__}", flush=True)
                        failures = 0
                    except Exception as exc:
                        print('Agent cycle failed:', type(exc).__name__, flush=True)
                        failures = min(5,failures+1)
            stop.wait(10 * 2**failures)
    finally:
        store.db.close()


def deliver_configured_email(store):
    """Keep mail configuration and delivery errors out of the collection loop."""
    try:
        from importlib.util import find_spec
        if getattr(sys, 'frozen', False) and find_spec("sentinelforge._local_mail_policy") is not None:
            from ._local_mail_policy import RECIPIENT, SENDER
            config = {'mode': 'email', 'email_to': RECIPIENT, 'gmail_from': SENDER}
        else:
            config = load_config()
        if not config:
            return
        credentials = load_gmail_credentials(config)
        if not credentials:
            print('Email paused: Gmail credentials unavailable.', file=sys.stderr, flush=True)
            return
        deliver_channels(store, config, credentials=credentials)
        if config.get("digest_hours") is not None and store.is_baselined():
            from .digest import tick
            tick(store.db, config, credentials)
    except Exception as exc:
        print(f'Email paused: {type(exc).__name__}', file=sys.stderr, flush=True)


def task_action(command):
    if os.name != 'nt':
        raise SystemExit('Task control requires Windows.')
    if command == 'start':
        _task_command('Start-ScheduledTask')
    elif command == 'stop':
        _task_command('Stop-ScheduledTask')
    elif command == 'uninstall':
        try:
            _task_command('Stop-ScheduledTask')
        except Exception:
            pass
        _task_command('Unregister-ScheduledTask -Confirm:$false')
        print('Background task removed. Security history and Gmail credentials preserved.')
        return
    print(f'Task {command} command completed.')


# SENTINELFORGE_SMTP_BACKOFF_V1
def deliver_channels(store, config, max_deliveries=25, credentials=None):
    """Deliver queued alerts with persistent SMTP retry protection."""
    import json
    import math
    import os
    import time
    from pathlib import Path

    if not config or not store.is_baselined():
        return

    try:
        check_config(config, credentials=credentials)
    except ValueError as exc:
        print("NOTIFICATIONS PAUSED:", exc, flush=True)
        return

    state_path = config_path().parent / "smtp_retry_state.json"

    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        state = {}

    if not isinstance(state, dict):
        state = {}
    deadline = state.get("next_attempt", 0)
    failures = state.get("failures", 0)
    if type(deadline) not in (int, float) or not 0 <= deadline < math.inf:
        deadline = 0
    if type(failures) is not int or failures < 0:
        failures = 0
    if time.time() < deadline:
        return

    def save_state(data):
        tmp = state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        os.replace(tmp, state_path)

    for channel in enabled_channels(config):
        for _ in range(max_deliveries):
            claim = store.claim_notification(channel)
            if claim is None:
                break
            alert_id, alert, claim_token = claim
            try:
                if credentials is None:
                    send(channel, alert, config)  # legacy caller compatibility
                else:
                    send(channel, alert, config, credentials=credentials)

            except Exception as exc:
                import smtplib
                # Authentication and transport failures affect the whole service.
                # An invalid destination or permanent message rejection affects
                # only this alert; do not starve unrelated critical alerts.
                permanent = isinstance(exc, (ValueError, smtplib.SMTPRecipientsRefused))
                if (isinstance(exc, smtplib.SMTPResponseException)
                        and not isinstance(exc, smtplib.SMTPAuthenticationError)
                        and 500 <= exc.smtp_code < 600):
                    permanent = True
                # Do not persist raw SMTP error bodies, which may contain PII.
                error = type(exc).__name__
                if permanent:
                    if not store.finish_notification(
                            alert_id, channel, claim_token, error, permanent=True):
                        raise RuntimeError('Email lease ownership lost during failure acknowledgement')
                    print(f'EMAIL PERMANENT FAILURE alert #{alert_id}: {error}; continuing queue',
                          flush=True)
                    continue

                failures += 1
                delay = min(14400, 300 * (2 ** min(failures - 1, 5)))

                # Gmail's temporary SMTP authentication lockout:
                # do not attempt login again for at least an hour.
                if ("454" in str(exc) or
                    "too many login attempts" in str(exc).lower() or
                    "authentication" in str(exc).lower()):
                    delay = max(delay, 3600)

                deadline = time.time() + delay
                if not store.finish_notification(
                        alert_id, channel, claim_token, error,
                        retry_after=deadline, max_attempts=8):
                    raise RuntimeError('Email lease ownership lost during failure acknowledgement')
                save_state({
                    "failures": failures,
                    "next_attempt": deadline
                })

                print(
                    f"EMAIL QUEUED alert #{alert_id}; "
                    f"SMTP retry paused for {delay // 60} minutes. "
                    f"Reason: {error}",
                    flush=True
                )
                return

            if not store.finish_notification(alert_id, channel, claim_token):
                raise RuntimeError('Email lease ownership lost after SMTP submission')
            save_state({"failures": 0, "next_attempt": 0})
            failures = 0
            print(f"NOTIFIED {channel} alert #{alert_id}", flush=True)


def run_self_test(store, timeout=75, sleep=time.sleep, monotonic=time.monotonic):
    """Enqueue a benign alert and let the already-running agent deliver it.

    Intentionally does not call SMTP itself: confirms agent/database/SMTP integration.
    Never resets notification baseline or modifies Windows event log cursors.
    """
    config = load_config()
    if not config or config.get('mode') != 'email':
        raise RuntimeError('Email notifications are not configured. Run setup first.')
    if not store.is_baselined():
        raise RuntimeError('Historical notification baseline not set. Refusing test.')
    if not load_gmail_credentials(config):
        raise RuntimeError('Gmail App Password missing from Windows Credential Manager.')
    stamp = datetime.now(timezone.utc).isoformat()
    test_alert = Alert(
        rule='sentinelforge-self-test', severity='info',
        title='TEST ONLY - SentinelForge automatic delivery',
        timestamp=stamp,
        evidence=[dict(channel='SentinelForge Test', record_id=0,
                       event_id=0, timestamp=stamp, provider='SentinelForge',
                       message='Synthetic self-test; NOT a security incident.')]
    )
    alert_id = store.save_alert(test_alert)
    print(f'SELF-TEST alert #{alert_id} queued. Waiting for the installed background agent...', flush=True)
    end = monotonic() + timeout
    while monotonic() < end:
        row = store.db.execute(
            "SELECT status, last_error FROM notification_state WHERE alert_id=? AND channel='email'",
            (alert_id,)
        ).fetchone()
        if row and row[0] == 'sent':
            print(f'PASS: background agent submitted test email for alert #{alert_id}. Confirm its arrival in the inbox.')
            return True
        if row and row[0] == 'failed':
            print(f'FAIL: email attempt for test alert #{alert_id}: {row[1]}', file=sys.stderr)
            return False
        sleep(2)
    print(f'FAIL: alert #{alert_id} was not marked sent within {timeout} seconds. Check agent and monitor.log.', file=sys.stderr)
    return False


def main():
    parser = argparse.ArgumentParser(description='SentinelForge: local Windows detection and email alerting')
    parser.add_argument('command', nargs='?', default='status', choices=['doctor','config','enterprise-enable','profile-plan','pilot-report','export-csv','export-jsonl','dashboard','scan','watch','demo','status','notify-pending','setup','baseline-notifications','agent','start','stop','uninstall','self-test'])
    parser.add_argument('--db', default=str(Path.home() / 'SentinelForgeData' / 'events.sqlite3'))
    parser.add_argument('--threshold', type=int, default=5)
    parser.add_argument('--interval', type=int, default=60, help='watch polling interval in seconds (minimum 30)')
    parser.add_argument('--max-events', type=int, default=500)
    parser.add_argument('--quiet', action='store_true')
    parser.add_argument('--severity', choices=['info', 'low', 'medium', 'high', 'critical'],
                        help='export only alerts of this severity')
    parser.add_argument('--email-status', choices=['sent', 'failed', 'grouped', 'not_recorded'],
                        help='export only alerts with this recorded email status')
    from datetime import date
    parser.add_argument('--from-date', type=date.fromisoformat, help='first UTC alert date (YYYY-MM-DD)')
    parser.add_argument('--to-date', type=date.fromisoformat, help='last UTC alert date (YYYY-MM-DD)')
    parser.add_argument('--local-only', action='store_true', help='collect without endpoint email in scan/watch mode')
    parser.add_argument('--profile', choices=['personal','enterprise'])
    parser.add_argument('--endpoint-alias')
    parser.add_argument('--profile-output')
    parser.add_argument("--enterprise-url")
    parser.add_argument("--enterprise-ca")
    parser.add_argument("operation", nargs="?", choices=["validate"])
    parser.add_argument("--rules", help="Version 1 JSON policy for scan, watch or validation")
    args = parser.parse_args()
    if args.command == "config" and args.operation != "validate":
        parser.error("expected config validate")
    if args.operation and args.command != "config":
        parser.error("unexpected operation")
    if args.rules and args.command not in ("config","watch","scan"):
        parser.error("--rules requires config validate, scan or watch")
    if args.command in ("config","doctor"):
        from .health import check, validate
        try:
            validate(load_config(), args.rules)
        except (OSError, ValueError, TypeError):
            parser.exit(2,"Invalid configuration or policy. Check local settings.\n")
        if args.command=="doctor":
            report=check(config_path().parent)
            print(json.dumps(report,indent=2))
            if not report["healthy"]:
                parser.exit(1)
        else:
            print("Policy and optional email settings validated")
        return
    if args.command == "enterprise-enable":
        if os.name != "nt" or not args.endpoint_alias or not args.enterprise_url:
            parser.error("enterprise-enable requires Windows, --endpoint-alias and --enterprise-url")
        from .endpoint_upload import configure
        data = config_path().parent
        store = Store(str(data / "events.sqlite3"))
        try:
            configure(data, store.db, args.endpoint_alias, args.enterprise_url, args.enterprise_ca)
        finally:
            store.db.close()
        print("Enterprise delivery enabled for future alerts.")
        return
    if args.enterprise_url or args.enterprise_ca:
        parser.error("Enterprise options require enterprise-enable")
    if args.command == 'profile-plan':
        from .profiles import deployment_plan, save_plan
        if not args.profile:
            parser.error('profile-plan requires --profile')
        try:
            plan = (save_plan(args.profile_output, args.profile, args.endpoint_alias)
                    if args.profile_output else deployment_plan(args.profile, args.endpoint_alias))
        except (ValueError, OSError) as error:
            parser.error(str(error))
        print(json.dumps(plan, indent=2))
        return
    if args.profile or args.endpoint_alias or args.profile_output:
        parser.error('profile options require profile-plan')
    if args.local_only and args.command not in ('scan','watch'):
        parser.error('--local-only requires scan or watch')
    if args.command != 'pilot-report' and (args.from_date or args.to_date):
        parser.error('--from-date and --to-date require pilot-report')
    if args.command != 'export-csv' and (args.severity or args.email_status):
        parser.error('--severity and --email-status require export-csv')
    if args.command == 'pilot-report':
        import sqlite3
        from .pilot import pilot_report
        if not args.from_date or not args.to_date or args.from_date > args.to_date:
            parser.error('pilot-report requires --from-date and --to-date in chronological order')
        try:
            print(pilot_report(args.db, args.from_date, args.to_date))
        except (OSError, sqlite3.Error) as error:
            parser.exit(1, f'Unable to generate report: {error}\n')
        return
    if args.command == 'export-jsonl':
        from .export_jsonl import export
        path, count = export(args.db)
        print(f'Exported {count} alerts to {path}')
        return
    if args.command == 'export-csv':
        from .reporting import export_csv
        import sqlite3
        try:
            output, count = export_csv(args.db, severity=args.severity, email_status=args.email_status)
        except (OSError, sqlite3.Error, ValueError) as error:
            parser.exit(1, f'Unable to export CSV: {error}\n')
        print(f'Exported {count} evidence rows to: {output}')
        print('Source database unchanged.')
        return

    if args.command == 'dashboard':
        from dashboard import Handler
        from http.server import ThreadingHTTPServer
        import webbrowser

        address = 'http://127.0.0.1:8765'
        server = ThreadingHTTPServer(('127.0.0.1', 8765), Handler)
        server.db_path = Path(args.db)
        print(f'SentinelForge dashboard: {address}', flush=True)
        webbrowser.open(address)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
        return

    if args.command == 'setup':
        setup()
        return
    if args.command == 'agent':
        agent()
        return
    if args.command in ('start','stop','uninstall'):
        task_action(args.command)
        return
    if args.command == 'demo':
        detector = Detector(threshold=args.threshold, policy_path=args.rules)
        for i in range(args.threshold):
            ev = Event('Security', 100+i, 4625, '2026-10-24T12:00:00+00:00', 'Microsoft-Windows-Security-Auditing', 'Synthetic failed logon for demonstration')
            for alert in detector.process(ev):
                print(json.dumps(asdict(alert), indent=2))
        return
    if args.command == 'status':
        if Path(args.db).is_file():
            import sqlite3
            try:
                with contextlib.closing(sqlite3.connect(Path(args.db).resolve().as_uri()+'?mode=ro',uri=True)) as db:
                    for channel,status,count in db.execute("SELECT channel,status,COUNT(*) FROM notification_state GROUP BY channel,status"):
                        print('Outbox',channel,status,count)
            except sqlite3.Error:
                print('Outbox summary unavailable')
        print('Platform:', platform.platform())
        print('Database:', args.db)
        print('HTTPS notifications configured:', bool(os.getenv('SENTINELFORGE_NTFY_URL')))
        print('Channels:', ', '.join(CHANNELS))
        store = Store(args.db)
        health = {row[0]: row[1:] for row in store.db.execute(
            'SELECT channel, last_success, error FROM channel_health')}
        for channel in CHANNELS:
            last, error = health.get(channel, (None, None))
            print(f'{channel}: last successful read {last or "none recorded"}'
                  + (f' | last check failed: {error}' if error else ''))
        total, pending = store.counts()
        print(f'Alerts stored: {total}')
        print('Legacy undelivered counter:', pending, '(includes historical baseline-excluded alerts)')
        try:
            config = load_config()
        except (ValueError, OSError) as exc:
            config = None
            print(f'Notification configuration error: {exc}', file=sys.stderr)
        print('Notification mode:', config.get('mode', 'unknown') if config else 'unavailable')
        print('Gmail credentials available:', bool(load_gmail_credentials(config)) if config else False)
        if os.name == 'nt':
            try:
                task_state = _powershell("(Get-ScheduledTask -TaskName 'SentinelForge Security Monitor' -ErrorAction Stop).State")
                print('Background task:', task_state)
            except Exception as exc:
                print(f'Background task status unavailable: {exc}')
        print('Historical notification baseline:', 'set' if store.is_baselined() else 'NOT SET')
        if config and store.is_baselined():
            for channel in enabled_channels(config): print(f'{channel} new undelivered:',store.channel_counts(channel))
        store.db.close()
        return
    store = Store(args.db)
    url = os.getenv('SENTINELFORGE_NTFY_URL','')
    token = os.getenv('SENTINELFORGE_NTFY_TOKEN','')
    if args.command == 'baseline-notifications':
        try: count=store.baseline()
        except RuntimeError as exc: sys.exit(str(exc))
        print(f'Historical notification baseline set at alert ID {count}. Existing alerts preserved; future alerts eligible.')
        store.db.close()
        return
    if args.command == 'self-test':
        try:
            ok = run_self_test(store)
        except Exception as exc:
            print(f'SELF-TEST ERROR: {exc}', file=sys.stderr)
            ok = False
        finally:
            store.db.close()
        if not ok:
            sys.exit(2)
        return
    if args.command == 'notify-pending':
        config = load_config()
        credentials = load_gmail_credentials(config)
        if not credentials:
            print('NOTIFICATIONS PAUSED: Gmail credentials unavailable.', file=sys.stderr)
            store.db.close()
            sys.exit(2)
        deliver_channels(store, config, credentials=credentials)
        if config.get("digest_hours") is not None and store.is_baselined():
            from .digest import tick
            tick(store.db, config, credentials)
        store.db.close()
        return
    if os.name != 'nt':
        sys.exit('Live scanning requires Windows. Use demo on other systems.')
    if args.interval < 30 or args.max_events < 1:
        parser.error('--interval must be >=30 and --max-events >=1')
    detector = Detector(threshold=args.threshold, policy_path=args.rules)
    try:
        while True:
            count, failed = scan(store, detector, args.max_events, args.quiet)
            # Existing pending alerts can be delivered even when a Windows log cannot be read.
            if not args.local_only:
                deliver_configured_email(store)
            print(f'Scan complete: {count} alerts, {len(failed)} failed channels', flush=True)
            if args.command == 'scan':
                if failed:
                    sys.exit(2)
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print('Monitoring stopped.')
    finally:
        store.db.close()

if __name__ == '__main__':
    main()

