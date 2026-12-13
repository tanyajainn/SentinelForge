import tempfile
import unittest
from pathlib import Path
from contextlib import closing
from sentinelforge.core import Store
from sentinelforge.macos import collect

class MacPreviewTests(unittest.TestCase):
    def test_baseline_and_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'agents'
            root.mkdir()
            p = root / 'example.plist'
            p.write_bytes(b'first')
            store = Store(str(Path(tmp) / 'events.db'))
            with closing(store.db):
                collect(store, [root])
                self.assertEqual(store.db.execute('SELECT COUNT(*) FROM alerts').fetchone()[0], 0)
                p.write_bytes(b'changed')
                collect(store, [root])
                collect(store, [root])
                p.unlink()
                collect(store, [root])
                self.assertEqual([r[0] for r in store.db.execute('SELECT rule FROM alerts ORDER BY id')], ['mac-launch-modified', 'mac-launch-removed'])
