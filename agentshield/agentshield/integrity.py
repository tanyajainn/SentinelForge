import hashlib
import hmac
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone

class IntegrityAudit:
    GENESIS = "0" * 64

    def __init__(self, path, key):
        if not isinstance(key, bytes) or len(key) < 32:
            raise ValueError("Minimum 32-byte key required")
        self.path = path
        self.key = key
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS secure_audit (
                    id INTEGER PRIMARY KEY,
                    payload TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    digest TEXT NOT NULL
                )
            """)

    def _sign(self, index, previous, payload):
        message = json.dumps(
            [index, previous, payload],
            separators=(",", ":")
        ).encode()
        return hmac.new(self.key, message, hashlib.sha256).hexdigest()

    def record(self, decision):
        payload = json.dumps({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "allowed": decision.allowed,
            "risk": decision.risk,
            "reason": decision.reason
        }, sort_keys=True)

        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT id,digest FROM secure_audit ORDER BY id DESC LIMIT 1"
            ).fetchone()
            index = row[0] + 1 if row else 1
            previous = row[1] if row else self.GENESIS
            digest = self._sign(index, previous, payload)
            db.execute(
                "INSERT INTO secure_audit VALUES(?,?,?,?)",
                (index, payload, previous, digest)
            )

    def count(self):
        with closing(sqlite3.connect(self.path)) as db:
            return db.execute(
                "SELECT COUNT(*) FROM secure_audit"
            ).fetchone()[0]

    def verify(self):
        previous = self.GENESIS
        expected = 1
        with closing(sqlite3.connect(self.path)) as db:
            rows = db.execute(
                "SELECT id,payload,previous_hash,digest FROM secure_audit ORDER BY id"
            )
            for index, payload, link, digest in rows:
                if index != expected or link != previous:
                    return False
                calculated = self._sign(index, previous, payload)
                if not hmac.compare_digest(calculated, digest):
                    return False
                previous = digest
                expected += 1
        return True
