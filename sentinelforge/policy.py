"""Versioned, non-executable rules for structured Windows records."""
import json
import hashlib
import re
from datetime import datetime, timezone
from pathlib import Path
from .core import Alert

PS = 'Microsoft-Windows-PowerShell/Operational'
WMI = 'Microsoft-Windows-WMI-Activity/Operational'
RDP = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'
DEFAULT = Path(__file__).with_name('rules.json')
LOGIC = {'rdp', 'special', 'session', 'runkey', 'wmi', 'encoded', 'binary', 'burst'}


def load(path=DEFAULT):
    if Path(path).stat().st_size > 131072:
        raise ValueError('policy too large')
    obj = json.loads(Path(path).read_text(encoding='utf-8-sig'))
    if not isinstance(obj, dict) or set(obj) != {'version','rules'} or type(obj['version']) is not int or obj['version'] != 1 or not isinstance(obj['rules'], list):
        raise ValueError('expected policy version 1')
    ids = set()
    for rule in obj['rules']:
        if not isinstance(rule, dict) or set(rule) != {'id','title','severity','attack','logic','threshold','allow','suppress'}:
            raise ValueError('invalid rule fields')
        for key in ('id','title','severity','attack','logic'):
            if not isinstance(rule[key], str) or not rule[key].isprintable() or len(rule[key]) > 120:
                raise ValueError('invalid rule text')
        if not re.fullmatch('[a-z][a-z0-9-]{1,63}',rule['id']) or rule['id'] in ids or rule['logic'] not in LOGIC or rule['severity'] not in ('low','medium','high','critical') or not re.fullmatch(r'T\d{4}(?:\.\d{3})?',rule['attack']) or not rule['title']:
            raise ValueError('invalid rule identity or logic')
        ids.add(rule['id'])
        for k,lo,hi in [('threshold',1,1000),('suppress',0,86400)]:
            if type(rule[k]) is not int or not lo <= rule[k] <= hi:
                raise ValueError('invalid limit')
        if not isinstance(rule['allow'],list) or any(not isinstance(x,str) or not x.strip() or len(x)>256 for x in rule['allow']):
            raise ValueError('invalid allowlist')
    return obj['rules']


def migrate(db):
    with db:
        db.execute('CREATE TABLE IF NOT EXISTS sf_migrations(version INTEGER PRIMARY KEY)')
        if db.execute('SELECT MAX(version) FROM sf_migrations').fetchone()[0] not in (None,1):
            raise ValueError('unknown extension schema')
        db.execute('CREATE TABLE IF NOT EXISTS sf_context(channel TEXT, rule TEXT, entity TEXT, stamp INTEGER, rid INTEGER, PRIMARY KEY(channel,rule,entity,rid))')
        db.execute('CREATE INDEX IF NOT EXISTS sf_context_time ON sf_context(stamp)')
        db.execute('INSERT OR IGNORE INTO sf_migrations VALUES(1)')


def match(e):
    if e.channel == 'Security':
        if e.event_id == 4624 and str(e.logon_type)=='10':
            return 'rdp'
        if e.event_id == 4672 and e.subject_sid and e.subject_sid not in ('S-1-5-18','S-1-5-19','S-1-5-20'):
            return 'special'
        if e.event_id == 4657 and re.search(r'(?i)\\currentversion\\run(?:once)?$',e.object_name or ''):
            return 'runkey'
        if e.event_id == 4688 and re.search(r'(?i)(?:^|[\\/])(?:mshta|regsvr32|rundll32)\.exe$',e.process_name or '') and re.search('https?://',e.command_line or '',re.I):
            return 'binary'
        if e.event_id == 4625 and e.target_username and e.target_username!='-' and (e.source_ip or e.workstation_name not in ('-',None,'')):
            return 'burst'
    if e.channel == RDP and e.event_id in (21,25) and e.remote_address not in (None,'','LOCAL','-'):
        return 'session'
    if e.channel == WMI and e.event_id == 5861:
        return 'wmi'
    if e.channel == PS and e.event_id == 4103 and re.search(r'(?i)\bFromBase64String\s*\(',e.payload or ''):
        return 'encoded'


def detect(db,e,rules,window):
    logic=match(e)
    if not logic:
        return []
    now=datetime.fromisoformat(e.timestamp.replace('Z','+00:00'))
    stamp=int((now if now.tzinfo else now.replace(tzinfo=timezone.utc)).timestamp())
    user=(e.target_username or e.subject_sid or '').strip().casefold()
    account=((e.target_domain or '').casefold()+'\\'+user).lstrip('\\')
    identity=[account,e.source_ip or (e.workstation_name or '').casefold(),str(e.logon_type),e.status,e.sub_status,e.remote_address]
    entity=hashlib.sha256(json.dumps(identity).encode()).hexdigest()
    db.execute('DELETE FROM sf_context WHERE stamp<?',(stamp-max(86400,window),))
    for rule in rules:
        if rule['logic']!=logic or account in {s.casefold() for s in rule['allow']}:
            continue
        key=(e.channel,rule['id'],entity)
        db.execute('INSERT OR IGNORE INTO sf_context VALUES(?,?,?,?,?)',(*key,stamp,e.record_id))
        last=db.execute('SELECT stamp FROM sf_context WHERE channel=? AND rule=? AND entity=? AND rid=-1',key).fetchone()
        if last and stamp-last[0]<rule['suppress']:
            continue
        count=db.execute('SELECT count(*) FROM sf_context WHERE channel=? AND rule=? AND entity=? AND stamp BETWEEN ? AND ? AND rid>=0',(*key,stamp-window,stamp)).fetchone()[0]
        if count<rule['threshold']:
            continue
        db.execute('DELETE FROM sf_context WHERE channel=? AND rule=? AND entity=?',key)
        db.execute('INSERT INTO sf_context VALUES(?,?,?,?,-1)',(*key,stamp))
        yield Alert(rule['id'],rule['severity'],rule['title'],e.timestamp,[dict(channel=e.channel,record_id=e.record_id,event_id=e.event_id,attack_id=rule['attack'],matched_count=count)])
