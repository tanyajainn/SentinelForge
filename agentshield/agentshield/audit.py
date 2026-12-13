import sqlite3
from contextlib import closing
from datetime import datetime, timezone

class AuditLog:
    def __init__(self, path):
        self.path = path
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS audit (
                    id INTEGER PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    allowed INTEGER NOT NULL,
                    risk INTEGER NOT NULL,
                    reason TEXT NOT NULL
                )
            """)

    def record(self, decision):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                "INSERT INTO audit(timestamp,allowed,risk,reason) VALUES(?,?,?,?)",
                (datetime.now(timezone.utc).isoformat(),
                 int(decision.allowed), decision.risk, decision.reason)
            )

    def count(self):
        with closing(sqlite3.connect(self.path)) as db:
            return db.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
