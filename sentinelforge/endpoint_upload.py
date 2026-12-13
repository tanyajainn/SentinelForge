"""Explicitly enabled enterprise delivery from the durable local alert log."""
import json
import re
import time
import uuid
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit
from .enrollment import Registry
from .enterprise_transport import upload

SERVICE = 'SentinelForge-Enterprise'


def validate(config):
    if not isinstance(config, dict) or set(config) != {'profile', 'alias', 'url', 'cafile'} or config['profile'] != 'enterprise':
        raise ValueError('Invalid enterprise configuration')
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,47}', config['alias']):
        raise ValueError('Invalid alias')
    u = urlsplit(config['url'])
    if u.scheme != 'https' or not u.hostname or u.username or u.password or u.query or u.fragment or u.path != '/v1/events':
        raise ValueError('Invalid HTTPS endpoint')
    if config['cafile'] is not None and not isinstance(config['cafile'], str):
        raise ValueError('Invalid CA file')
    return config


def credential(config, token=None):
    # Explicit Windows backend: never fall back to plaintext keyrings.
    from keyring.backends.Windows import WinVaultKeyring
    vault = WinVaultKeyring()
    account = config['alias'] + '@' + config['url']
    if token is not None:
        Registry.digest(token)
        vault.set_password(SERVICE, account, token)
    else:
        value = vault.get_password(SERVICE, account)
        Registry.digest(value)
        return value


def initialize(db, config):
    identity = json.dumps(config, sort_keys=True)
    with db:
        db.execute('CREATE TABLE IF NOT EXISTS enterprise_delivery (identity TEXT PRIMARY KEY, instance TEXT NOT NULL, cursor INTEGER NOT NULL, next_attempt REAL NOT NULL, failures INTEGER NOT NULL)')
        db.execute('INSERT OR IGNORE INTO enterprise_delivery VALUES(?,?,(SELECT COALESCE(MAX(id),0) FROM alerts),0,0)', (identity, uuid.uuid4().hex))
    return identity


def tick(db, path, now=None, lookup=credential, sender=upload):
    """One bounded attempt; durable cursor advances only after server acknowledgement."""
    path = Path(path)
    if not path.is_file():
        return 'disabled'
    config = validate(json.loads(path.read_text(encoding='utf-8')))
    identity = initialize(db, config)
    now = time.time() if now is None else now
    instance, cursor, deadline, failures = db.execute('SELECT instance,cursor,next_attempt,failures FROM enterprise_delivery WHERE identity=?', (identity,)).fetchone()
    if now < deadline:
        return 'waiting'
    rows = db.execute('SELECT id,timestamp,severity,rule FROM alerts WHERE id>? ORDER BY id LIMIT 100', (cursor,)).fetchall()
    events = []
    for i, stamp, severity, rule in rows:
        # Only fixed metadata columns are read; never serialize payload/evidence.
        if not isinstance(rule, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,80}', rule) or severity not in {'info','low','medium','high','critical'}:
            raise ValueError('Invalid local alert metadata')
        if not isinstance(stamp, str) or len(stamp)>40 or datetime.fromisoformat(stamp.replace('Z','+00:00')).tzinfo is None:
            raise ValueError('Invalid local timestamp')
        events.append(dict(event_id=f'{instance}-{i}', stamp=stamp, severity=severity, rule=rule))
    try:
        result = sender(config['url'], lookup(config), events, cafile=config['cafile'])
        if not isinstance(result, dict) or type(result.get('accepted')) is not int or not 0 <= result['accepted'] <= len(events):
            raise ValueError('Invalid acknowledgement')
    except Exception:
        with db:
            db.execute('UPDATE enterprise_delivery SET failures=?,next_attempt=? WHERE identity=?', (min(failures+1,10), now+min(900, 30*2**min(failures,5)), identity))
        return 'retry'
    with db:
        db.execute('UPDATE enterprise_delivery SET cursor=MAX(cursor,?), failures=0,next_attempt=? WHERE identity=?', (rows[-1][0] if rows else cursor, now+(10 if rows else 60), identity))
    return 'sent' if rows else 'heartbeat'


def configure(data, db, alias, url, cafile=None):
    import getpass
    config = validate(dict(profile='enterprise', alias=alias.lower(), url=url, cafile=cafile))
    path = Path(data) / 'enterprise.json'
    if path.exists():
        raise ValueError('Enterprise configuration already exists; refusing overwrite')
    token = getpass.getpass('Device token (hidden): ')
    credential(config, token)
    initialize(db, config)
    with path.open('x', encoding='utf-8') as output:
        json.dump(config, output)
