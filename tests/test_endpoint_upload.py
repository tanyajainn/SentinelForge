import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from sentinelforge.endpoint_upload import tick


class EndpointTests(unittest.TestCase):
    def test_durable_retry_and_privacy(self):
        with tempfile.TemporaryDirectory() as tmp, closing(sqlite3.connect(Path(tmp)/'local.db')) as db:
            db.execute('CREATE TABLE alerts(id INTEGER PRIMARY KEY,timestamp TEXT,severity TEXT,rule TEXT,payload TEXT)')
            path = Path(tmp)/'enterprise.json'
            calls = []
            def send(url, token, events, **kwargs):
                calls.append(events)
                if len(calls)==2:
                    raise OSError('offline')
                return {'accepted':len(events)}
            def run(now):
                return tick(db,path,now,lookup=lambda c:'test',sender=send)
            self.assertEqual(run(0),'disabled')
            db.execute("INSERT INTO alerts VALUES(1,'2026-01-01T00:00:00Z','high','rule','private')")
            path.write_text(json.dumps(dict(profile='enterprise',alias='lab',url='https://example.test/v1/events',cafile=None)))
            self.assertEqual(run(0),'heartbeat')
            db.execute("INSERT INTO alerts VALUES(2,'2026-01-01T00:00:00Z','high','rule','private')")
            self.assertEqual(run(60),'retry')
            self.assertEqual(run(61),'waiting')
            self.assertEqual(run(90),'sent')
            self.assertEqual(calls[1],calls[2])
            self.assertEqual(set(calls[2][0]),{'event_id','stamp','severity','rule'})
            self.assertEqual(run(100),'heartbeat')
            self.assertEqual(calls[-1],[])
