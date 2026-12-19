from pathlib import Path
from tempfile import TemporaryDirectory
import json,unittest
from sentinelforge.core import Store
from sentinelforge.signed_campus import publish,receive,render


class Snapshot(unittest.TestCase):
    def test_review(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            share=root/'share'
            cache=root/'cache'
            for d in (share,cache):
                (d/'LAB').mkdir(parents=True)
            db=root/'data.db'
            s=Store(str(db))
            s.record_channel_check('Security')
            s.db.close()
            key=b'k'*32
            publish(db,share,'LAB',key)
            file=share/'LAB'/'signed.json'
            obj=json.loads(file.read_text())
            stamp=obj['body']['stamp']
            for time in [stamp+91*10**9,stamp-31*10**9]:
                with self.assertRaises(ValueError):
                    receive(share,cache,'LAB',key,time)
            with self.assertRaises(ValueError):
                receive(share,cache,'LAB',b'x'*32)
            receive(share,cache,'LAB',key)
            self.assertIn('Reporting',render(cache,['LAB']))
            with self.assertRaises(ValueError):
                receive(share,cache,'LAB',key)
            obj['body']['stamp']+=1
            file.write_text(json.dumps(obj))
            with self.assertRaises(ValueError):
                receive(share,cache,'LAB',key)
