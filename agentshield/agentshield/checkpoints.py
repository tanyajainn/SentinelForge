"""Authenticated audit-prefix checkpoints; keep key and latest checkpoint off host."""
import hashlib
import hmac
import json
import sqlite3
from contextlib import closing
from pathlib import Path


def _encode(value):
    return json.dumps(value, ensure_ascii=True, separators=(',', ':'), allow_nan=False).encode('ascii')


def _key(key):
    if type(key) is not bytes or len(key) < 32:
        raise ValueError('Checkpoint key must contain at least 32 bytes')


def _prefix(path, limit=None):
    uri = Path(path).resolve().as_uri() + '?mode=ro'
    digest = hashlib.sha256(b'SentinelForge audit prefix v1\0')
    count = 0
    with closing(sqlite3.connect(uri, uri=True)) as db:
        sql = 'SELECT id,payload,previous_hash,digest FROM secure_audit'
        rows = db.execute(sql + ' ORDER BY id' if limit is None else sql + ' WHERE id <= ? ORDER BY id', () if limit is None else (limit,))
        for row in rows:
            count += 1
            if row[0] != count:
                raise ValueError('Noncontiguous audit records')
            data = _encode(row)
            digest.update(len(data).to_bytes(8, 'big'))
            digest.update(data)
    return count, digest.hexdigest()


def create_checkpoint(path, key, stream_id):
    """Call from a trusted verifier after checking the underlying audit chain."""
    _key(key)
    if type(stream_id) is not str or not 1 <= len(stream_id) <= 128:
        raise ValueError('Invalid stream identity')
    count, digest = _prefix(path)
    body = [1, stream_id, count, digest]
    return {'body': body, 'mac': hmac.new(key, _encode(body), hashlib.sha256).hexdigest()}


def verify_checkpoint(path, key, stream_id, checkpoint):
    """Verify the anchored prefix; later records require normal chain verification."""
    _key(key)
    try:
        if type(checkpoint) is not dict or set(checkpoint) != {'body', 'mac'}:
            return False
        body, mac = checkpoint['body'], checkpoint['mac']
        if type(body) is not list or len(body) != 4 or type(mac) is not str:
            return False
        version, identity, count, digest = body
        if type(version) is not int or version != 1 or identity != stream_id or type(count) is not int or count < 0 or count > 2**63-1 or type(digest) is not str:
            return False
        expected = hmac.new(key, _encode(body), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, mac):
            return False
        actual_count, actual_digest = _prefix(path, count)
        return actual_count == count and hmac.compare_digest(actual_digest, digest)
    except (ValueError, TypeError, OverflowError, sqlite3.Error, OSError):
        return False
