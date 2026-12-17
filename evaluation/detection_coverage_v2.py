"""Offline Windows detection coverage inventory, using inert synthetic events.

Run: python -m evaluation.detection_coverage_v2
No commands in event text are executed. No real logs, mail, or firewall access.
"""
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch
import json

from sentinelforge.core import Detector, Event, Store, RULES
from sentinelforge.advanced import RULE_META
from sentinelforge.export_jsonl import LEGACY_ATTACK
from sentinelforge.windows import CHANNELS, fetch

SEC = 'Security'
PS = 'Microsoft-Windows-PowerShell/Operational'
DEF = 'Microsoft-Windows-Windows Defender/Operational'
START = datetime(2026, 1, 1, tzinfo=timezone.utc)

@dataclass(frozen=True)
class Case:
    rule: str
    event_ids: str
    positive_label: str
    benign_label: str
    positive: tuple
    benign: tuple
    advisory: bool = False

def ev(eid, n=1, channel=None, seconds=None, message='Synthetic fixture', **attrs):
    channel = channel or next(c for c, ids in CHANNELS.items() if eid in ids)
    return Event(channel, n, eid, (START + timedelta(seconds=n*5 if seconds is None else seconds)).isoformat(),
                 'SyntheticFixture', message, **attrs)

# These are labelled, hypothetical contexts. Some event-only rules cannot
# distinguish a legitimate action from an attacker performing the same action.
POINTS = {
    1116: ('Defender flags a threat', 'Defender flags a harmless test sample or false positive'),
    1117: ('Defender remediates a threat', 'Defender successfully handles an approved test sample'),
    1118: ('Threat remediation fails', 'Remediation of an approved test sample fails'),
    5001: ('Unauthorized real-time protection disable', 'Approved maintenance disables protection'),
    5013: ('Tampering attempt blocked', 'Approved administrator setting change blocked'),
    5007: ('Unexpected protection configuration change', 'Approved Defender configuration change'),
    4698: ('Unexpected scheduled task', 'Approved scheduled task'),
    4722: ('Unauthorized account enablement', 'Helpdesk enables employee account'),
    4726: ('Unauthorized account deletion', 'Approved employee offboarding'),
    4740: ('Account lockout during attack', 'Employee forgets password'),
    4720: ('Unauthorized new account', 'Approved account provisioning'),
    4728: ('Unauthorized privileged group addition', 'Approved global group change'),
    4732: ('Unauthorized privileged group addition', 'Approved local group change'),
    4697: ('Unexpected service installation', 'Approved service installation'),
    7045: ('Unexpected service installation', 'Approved software update installs a service'),
    1102: ('Unexpected security log clear', 'Authorized lab log maintenance'),
    4719: ('Unauthorized audit-policy change', 'Approved audit-policy maintenance'),
}

def login(count, addr=None, spray=False, distributed=False, slow=False):
    return tuple(ev(4625,n,seconds=n*900 if slow else n*5,
                    source_ip=('8.8.8.8','1.1.1.1','9.9.9.9')[n%3] if distributed else addr,
                    target_username=f'user{n}' if spray else 'user',
                    target_domain='LAB') for n in range(1,count+1))

def case(rule, ids, pos, neg, p, b, advisory=False):
    return Case(rule,ids,pos,neg,tuple(p),tuple(b),advisory)

def cases():
    rows = [case(f'event-{eid}',str(eid),pos,neg,
                 [ev(eid,message='Synthetic event: '+pos)],
                 [ev(eid,message='Synthetic event: '+neg)],True)
            for eid,(pos,neg) in POINTS.items()]
    for rule,addr in [('event-4625',None),('event-4625-source','8.8.8.8'),
                      ('correlation-account-failures','8.8.8.8'),
                      ('internal-account-failures','10.1.2.3'),
                      ('ipv6-account-failures','fd00::12')]:
        rows.append(case(rule,'4625','Repeated authentication failures','Single mistyped password',
                         login(5,addr),login(1,addr)))
    for rule,addr in [('correlation-password-spray','8.8.8.8'),
                      ('internal-password-spray','10.1.2.3'),
                      ('ipv6-password-spray','fd00::12')]:
        rows.append(case(rule,'4625','Five distinct accounts fail from same source',
                         'Repeated errors by only one account',login(5,addr,spray=True),login(5,addr)))
    rows += [
        case('distributed-account-failures','4625','Repeated failures across three sources','Same source only',
             login(5,distributed=True),login(5,'8.8.8.8')),
        case('slow-account-failures','4625','Prolonged repeated failures','Isolated failures over time',
             login(12,'8.8.8.8',slow=True),login(2,'8.8.8.8',slow=True)),
        case('correlation-logon-success','4625+4624','Failure burst then same account/source success','Success by different account',
             login(5,'8.8.8.8')+(ev(4624,6,source_ip='8.8.8.8',target_domain='LAB',target_username='user'),),
             login(5,'8.8.8.8')+(ev(4624,6,source_ip='8.8.8.8',target_domain='LAB',target_username='other'),)),
        case('correlation-new-privileged-account','4720+4728/4732','New account then privileged membership','New account then ordinary membership',
             [ev(4720,target_sid='S-1-5-21-1-2-3-1001'),ev(4732,2,member_sid='S-1-5-21-1-2-3-1001',target_sid='S-1-5-32-544')],
             [ev(4720,target_sid='S-1-5-21-1-2-3-1001'),ev(4732,2,member_sid='S-1-5-21-1-2-3-1001',target_sid='S-1-5-32-545')]),
        case('process-suspicious-parent','4688','Office starts script shell','Office starts ordinary viewer',
             [ev(4688,parent_process='winword.exe',process_name='powershell.exe')],[ev(4688,parent_process='winword.exe',process_name='viewer.exe')]),
        case('process-shadow-deletion','4688','Synthetic recovery-deletion indicator','Ordinary process text',
             [ev(4688,command_line='vssadmin delete shadows')],[ev(4688,command_line='backup status')]),
        case('powershell-obfuscated','4104','Synthetic encoded-script indicator','Plain script text',
             [ev(4104,script_block='FromBase64String(')],[ev(4104,script_block='Write-Host hello')]),
        case('powershell-download-execute','4104','Inert download and expression keywords','Download keyword alone',
             [ev(4104,script_block='DownloadString IEX')],[ev(4104,script_block='DownloadString')]),
        case('defender-exclusion-change','5007','Synthetic exclusion change indicator','Ordinary setting change',
             [ev(5007,message=r'Defender Exclusions\Paths fixture')],[ev(5007,message='Approved unrelated setting')]),
    ]
    return rows

def run_events(events, collector=False):
    with TemporaryDirectory() as tmp:
        store=Store(str(Path(tmp)/'coverage.sqlite3'))
        detector=Detector()
        try:
            channel=events[0].channel
            if collector:
                payload={'oldest':1,'newest':max(e.record_id for e in events),
                         'events':[asdict(e) for e in events]}
                response=SimpleNamespace(returncode=0,stdout=json.dumps(payload),stderr='')
                with patch('sentinelforge.windows.subprocess.run',return_value=response):
                    events=fetch(channel,0)
            alerts=store.ingest_batch(channel,list(events),detector)
            return {r for alert in alerts for r in
                    [alert.rule]+[c['rule'] for detail in alert.evidence for c in detail.get('correlations',[])]}
        finally:
            store.db.close()

def evaluate(row, collector=False):
    p=row.rule in run_events(row.positive,collector)
    b=row.rule in run_events(row.benign,collector)
    return p,b

def verdict(result, advisory=False):
    p,b=result
    return ('MISS' if not p else 'HIT') + (' / benign alert (advisory)' if b and advisory else ' / benign alert' if b else ' / benign quiet')

def markdown():
    header = ['# Windows endpoint detection coverage v2','',
              'Synthetic developer-designed fixtures; no commands are executed, no real attacks are simulated, and no live Windows collection is measured.',
              'ATT&CK IDs are candidate associations taken from the repository mappings, not independent ATT&CK certification. Blank mappings intentionally remain unassigned. Benign alerts are not automatically defects for explicitly advisory rules.','',
              'Each result is a rule-specific observation; overlapping rules can emit other alerts. Collector path uses mocked PowerShell JSON followed by the real Windows parser and ingestion pipeline, not native Windows acquisition. Malicious contexts are hypothetical.','',
              '| Rule | Event ID(s) | ATT&CK (repo mapping) | Malicious-context fixture | Benign fixture | Detector-only | Mock collector → store | VM evidence |',
              '|---|---|---|---|---|---|---|---|']
    misses = []
    for row in cases():
        detector_result = evaluate(row)
        collector_result = evaluate(row, True)
        if not collector_result[0]:
            misses.append(row.rule)
        attack=RULE_META.get(row.rule,(None,LEGACY_ATTACK.get(row.rule),None))[1] or '—'
        header.append('| '+' | '.join([row.rule,row.event_ids,attack,row.positive_label,row.benign_label,
                      verdict(detector_result,row.advisory),verdict(collector_result,row.advisory),'Pending'])+' |')
    header += ['', '## Operational health and contextual events (not included in attack-rule totals)',
               '- 4624 by itself is intentionally quiet; tested as part of logon-success correlation.',
               '- monitor-outage, monitor-recovery and monitor-log-discontinuity are operational signals; see existing collection recovery and log discontinuity tests.',
               '- macOS preview, AI gateway, and synthetic self-test alerts are outside this Windows detection study.',
               '', '## Evidence gap backlog',
               ('- Collector fixture misses: ' + ', '.join(misses) if misses else
                '- All 34 positive fixtures triggered through the mocked collector; native VM evidence remains pending.'),
               '- Evaluate high-noise advisory categories against labelled normal use before attempting suppression.',
               '- Acquire independently labelled, de-identified Windows VM event traces in an authorized lab, keeping raw artifacts private.',
               '- Report results by rule and scenario; do not infer population accuracy, real-world false-positive rates, or ATT&CK coverage from these paired development fixtures.',
               '- Existing coverage files remain unchanged; this is a separate, reproducible snapshot.']
    return '\n'.join(header)+'\n'

if __name__=='__main__':
    print(markdown(),end='')
