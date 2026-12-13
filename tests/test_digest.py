import sqlite3
from contextlib import closing
import unittest
from unittest.mock import Mock
from sentinelforge.digest import tick

class DigestTests(unittest.TestCase):
    def test_baseline_retry_and_privacy(self):
        with closing(sqlite3.connect(':memory:')) as db, db:
            db.execute('CREATE TABLE alerts(id INTEGER PRIMARY KEY,severity TEXT,rule TEXT,payload TEXT)')
            db.execute("INSERT INTO alerts VALUES(1,'high','old','secret')")
            send=Mock()
            cfg={'digest_hours':1}
            self.assertFalse(tick(db,cfg,None,now=0,sender=send))
            db.execute("INSERT INTO alerts VALUES(2,'high','event-4625','private payload')")
            send.side_effect=OSError('offline')
            with self.assertRaises(OSError):
                tick(db,cfg,None,now=3600,sender=send)
            self.assertFalse(tick(db,cfg,None,now=3601,sender=send))
            send.side_effect=None
            self.assertTrue(tick(db,cfg,None,now=4500,sender=send))
            body=send.call_args.args[1]
            self.assertIn('event-4625',body)
            self.assertNotIn('private payload',body)
            self.assertNotIn('old',body)
            self.assertFalse(tick(db,cfg,None,now=4501,sender=send))
