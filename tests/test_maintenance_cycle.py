import sqlite3, unittest, tempfile
from pathlib import Path
from sentinelforge.maintenance import rotate,snapshot


class Maintenance(unittest.TestCase):
    def test_cycle(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            log=root/'test.log'
            log.write_bytes(b'x'*1024)
            rotate(log,1024,1)
            self.assertFalse(log.exists())
            db=sqlite3.connect(':memory:')
            self.addCleanup(db.close)
            db.execute('CREATE TABLE saved(id INTEGER)')
            db.execute('INSERT INTO saved VALUES(7)')
            db.commit()
            old=snapshot(db,root,1)
            new=snapshot(db,root,1)
            self.assertFalse(old.exists())
            copy=sqlite3.connect(new)
            try:
                self.assertEqual(copy.execute('SELECT * FROM saved').fetchone(),(7,))
            finally:
                copy.close()
