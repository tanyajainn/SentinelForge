"""Local enterprise registry and authenticated metadata ingestion primitives.
No listener or endpoint transmission is started by this module.
"""
import hashlib
import secrets
import sqlite3
import time
import re
from datetime import datetime
from contextlib import closing


class Registry:
    def __init__(self, path):
        self.path = path
        with closing(sqlite3.connect(path)) as db, db:
            db.executescript('''CREATE TABLE IF NOT EXISTS devices(
                alias TEXT PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL,
                expires REAL NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
                last_seen REAL);
                CREATE TABLE IF NOT EXISTS metadata(
                alias TEXT NOT NULL, event_id TEXT NOT NULL, stamp TEXT NOT NULL,
                severity TEXT NOT NULL, rule TEXT NOT NULL,
                PRIMARY KEY(alias,event_id));''')
            db.execute('BEGIN IMMEDIATE')
            if 'received_at' not in {r[1] for r in db.execute('PRAGMA table_info(metadata)')}:
                db.execute('ALTER TABLE metadata ADD COLUMN received_at REAL')
            db.execute('UPDATE metadata SET received_at=? WHERE received_at IS NULL', (time.time(),))

    def enroll(self, alias, lifetime=86400):
        if not isinstance(alias,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,47}',alias):
            raise ValueError('Invalid alias')
        if type(lifetime) is not int or not 60 <= lifetime <= 2592000:
            raise ValueError('Invalid token lifetime')
        token = secrets.token_urlsafe(32)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('INSERT INTO devices(alias,token_hash,expires) VALUES(?,?,?)',
                       (alias.lower(),self.digest(token),time.time()+lifetime))
        return token

    @staticmethod
    def digest(token):
        if not isinstance(token,str) or not re.fullmatch(r'[A-Za-z0-9_-]{43}',token):
            raise PermissionError('Invalid device token')
        return hashlib.sha256(token.encode('ascii')).hexdigest()

    def revoke(self, alias):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('UPDATE devices SET revoked=1 WHERE alias=?',(alias.lower(),))

    def ingest(self, token, events):
        if not isinstance(events,list) or len(events)>250:
            raise ValueError('Invalid batch')
        for e in events:
            if not isinstance(e,dict) or set(e)!={'event_id','stamp','severity','rule'}:
                raise ValueError('Only alert metadata accepted')
            if not all(isinstance(v,str) for v in e.values()):
                raise ValueError('Invalid metadata types')
            if not re.fullmatch(r'[A-Za-z0-9_-]{1,80}',e['event_id']) or not re.fullmatch(r'[A-Za-z0-9_-]{1,80}',e['rule']):
                raise ValueError('Invalid metadata identifier')
            if e['severity'] not in {'info','low','medium','high','critical'} or len(e['stamp'])>40 or datetime.fromisoformat(e['stamp'].replace('Z','+00:00')).tzinfo is None:
                raise ValueError('Invalid severity or timestamp')
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('BEGIN IMMEDIATE')
            now=time.time()
            row=db.execute('SELECT alias FROM devices WHERE token_hash=? AND revoked=0 AND expires>?',(self.digest(token),now)).fetchone()
            if row is None:
                raise PermissionError('Device not authorized')
            alias=row[0]
            count=0
            for e in events:
                existing = db.execute('SELECT stamp,severity,rule FROM metadata WHERE alias=? AND event_id=?', (alias,e['event_id'])).fetchone()
                if existing is not None:
                    if existing != (e['stamp'],e['severity'],e['rule']):
                        raise ValueError('Conflicting event identifier')
                    continue
                count += db.execute('INSERT INTO metadata(alias,event_id,stamp,severity,rule,received_at) VALUES(?,?,?,?,?,?)', (alias,e['event_id'],e['stamp'],e['severity'],e['rule'],now)).rowcount
            db.execute('UPDATE devices SET last_seen=? WHERE alias=?',(now,alias))
            return count

    def offline(self, seconds=300):
        if type(seconds) is not int or seconds<1:
            raise ValueError('Invalid heartbeat interval')
        with closing(sqlite3.connect(self.path)) as db:
            return [r[0] for r in db.execute('SELECT alias FROM devices WHERE revoked=0 AND expires>? AND (last_seen IS NULL OR last_seen<?) ORDER BY alias',(time.time(),time.time()-seconds))]
