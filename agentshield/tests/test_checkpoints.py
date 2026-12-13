import sqlite3
import tempfile
import unittest
from pathlib import Path
from contextlib import closing
from agentshield.checkpoints import create_checkpoint, verify_checkpoint


class CheckpointTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'audit.db'
        self.key = b'k' * 32
        self.change('CREATE TABLE secure_audit(id INTEGER PRIMARY KEY,payload TEXT,previous_hash TEXT,digest TEXT)')
        self.change("INSERT INTO secure_audit VALUES(1,'a','0','1'),(2,'b','1','2')")
        self.cp = create_checkpoint(self.path, self.key, 'lab')

    def change(self, sql):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(sql)

    def verify(self):
        return verify_checkpoint(self.path, self.key, 'lab', self.cp)

    def test_valid(self):
        self.assertTrue(self.verify())

    def test_append(self):
        self.change("INSERT INTO secure_audit VALUES(3,'c','2','3')")
        self.assertTrue(self.verify())

    def test_truncation(self):
        self.change('DELETE FROM secure_audit WHERE id=2')
        self.assertFalse(self.verify())

    def test_mutation(self):
        self.change("UPDATE secure_audit SET payload='changed' WHERE id=1")
        self.assertFalse(self.verify())

    def test_wrong_key(self):
        self.assertFalse(verify_checkpoint(self.path, b'x'*32, 'lab', self.cp))

    def test_wrong_stream(self):
        self.assertFalse(verify_checkpoint(self.path, self.key, 'other', self.cp))

    def test_forged_checkpoint(self):
        self.cp['body'][2] = 1
        self.assertFalse(self.verify())

    def test_missing_database(self):
        self.path.unlink()
        self.assertFalse(self.verify())
        self.assertFalse(self.path.exists())
