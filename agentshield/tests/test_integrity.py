import unittest
import tempfile
import secrets
import sqlite3
from pathlib import Path
from contextlib import closing
from agentshield.engine import Decision
from agentshield.integrity import IntegrityAudit
from agentshield.gateway import Gateway

class IntegrityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "secure.db"
        self.key = secrets.token_bytes(32)
        self.audit = IntegrityAudit(self.path, self.key)
        for _ in range(3):
            self.audit.record(Decision(True, 0, "Allowed"))

    def test_valid_chain(self):
        self.assertTrue(self.audit.verify())

    def test_persistence(self):
        reopened = IntegrityAudit(self.path, self.key)
        self.assertEqual(reopened.count(), 3)
        self.assertTrue(reopened.verify())

    def test_modified_record(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE secure_audit SET payload='modified' WHERE id=2")
        self.assertFalse(self.audit.verify())

    def test_deleted_middle_record(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DELETE FROM secure_audit WHERE id=2")
        self.assertFalse(self.audit.verify())

    def test_wrong_key(self):
        other = IntegrityAudit(self.path, secrets.token_bytes(32))
        self.assertFalse(other.verify())

    def test_short_key(self):
        with self.assertRaises(ValueError):
            IntegrityAudit(self.path, b"short")

    def test_gateway_integration(self):
        gateway = Gateway(
            {"search": lambda query: query},
            {"search": {"query": str}},
            self.audit
        )
        gateway.execute("search", {"query": "Python"})
        with self.assertRaises(PermissionError):
            gateway.execute("shell", {})
        self.assertEqual(self.audit.count(), 5)
        self.assertTrue(self.audit.verify())
