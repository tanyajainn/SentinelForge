import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from sentinelforge.enrollment import Registry


class EnterpriseAdversarialTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.registry = Registry(Path(tmp.name) / 'registry.db')
        self.token = self.registry.enroll('lab-01')
        self.event = dict(event_id='one', stamp='2026-01-01T00:00:00Z', severity='high', rule='test')

    def test_conflicting_replay_rolls_back_batch(self):
        self.registry.ingest(self.token, [self.event])
        with self.assertRaises(ValueError):
            self.registry.ingest(self.token, [dict(self.event, event_id='two'), dict(self.event, severity='low')])
        self.assertEqual(self.registry.ingest(self.token, [dict(self.event, event_id='two')]), 1)

    def test_expired_token(self):
        with closing(sqlite3.connect(self.registry.path)) as db, db:
            db.execute('UPDATE devices SET expires=0')
        with self.assertRaises(PermissionError):
            self.registry.ingest(self.token, [self.event])

    def test_identity_cannot_be_supplied_by_client(self):
        with self.assertRaises(ValueError):
            self.registry.ingest(self.token, [dict(self.event, alias='other')])

    def test_receipt_timestamp_written_at_ingestion(self):
        self.registry.ingest(self.token, [self.event])
        with closing(sqlite3.connect(self.registry.path)) as db:
            self.assertGreater(db.execute('SELECT received_at FROM metadata').fetchone()[0], 0)

    def test_exact_replay_is_idempotent(self):
        self.assertEqual(self.registry.ingest(self.token, [self.event]), 1)
        self.assertEqual(self.registry.ingest(self.token, [self.event]), 0)
