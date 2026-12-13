import tempfile
import unittest
import sqlite3
from contextlib import closing
from pathlib import Path
from sentinelforge.enrollment import Registry
from sentinelforge.enterprise_transport import prune, upload

class TransportTests(unittest.TestCase):
    def test_retention_and_ingestion(self):
        with tempfile.TemporaryDirectory() as tmp:
            registry = Registry(str(Path(tmp)/'registry.db'))
            token = registry.enroll('lab-01')
            event = dict(event_id='one', stamp='2026-01-01T00:00:00Z', severity='high', rule='test')
            prune(registry)
            self.assertEqual(registry.ingest(token, [event]), 1)
            self.assertEqual(prune(registry), 0)
            with closing(sqlite3.connect(registry.path)) as db, db:
                db.execute('UPDATE metadata SET received_at=0')
            self.assertEqual(prune(registry), 1)
    def test_plaintext_rejected(self):
        with self.assertRaises(ValueError):
            upload('http://localhost/v1/events', 'invalid', [])
    def test_retention_bounds(self):
        with self.assertRaises(ValueError):
            prune(None, 0)
