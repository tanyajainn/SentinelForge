import unittest,json,tempfile,sqlite3
from dataclasses import replace
from pathlib import Path
from evaluation.paired import extra,xml_roundtrip,run_events,ev,Store,Detector
from sentinelforge.policy import load
from sentinelforge.health import validate,check


class Structured(unittest.TestCase):
    def test_pairs(self):
        for row in extra():
            with self.subTest(row.rule):
                self.assertIn(row.rule,run_events([xml_roundtrip(x) for x in row.positive],True))
                self.assertNotIn(row.rule,run_events(row.benign,True))

    def test_split(self):
        events=list(extra())[-1].positive
        for field,value in [('target_username','other'),('status','different'),('sub_status','other'),('workstation_name','other'),('logon_type',10)]:
            self.assertNotIn('context-burst',run_events([*events[:-1],replace(events[-1],**{field:value})],True))

    def test_upgrade(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'old.db'
            db=sqlite3.connect(p)
            db.execute('CREATE TABLE cursor(channel TEXT PRIMARY KEY, record_id INTEGER NOT NULL)')
            db.execute("INSERT INTO cursor VALUES('Security',42)")
            db.commit()
            db.close()
            for _ in range(2):
                store=Store(str(p))
                self.assertEqual(store.cursor('Security'),42)
                store.db.close()

    def test_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'test.json'
            rule=load()[1]
            for mod in [{'threshold':False},{'logic':'unknown'},{'allow':[1]},{'extra':0},{'id':'!'},{'suppress':-1}]:
                p.write_text(json.dumps(dict(version=1,rules=[dict(rule,**mod)])))
                with self.assertRaises(ValueError):
                    load(p)
            with self.assertRaises(ValueError):
                validate(dict(mode='email',email_to='x@y',token='test'))
            validate(None)
            self.assertIn('issues',check(Path(tmp)))

    def test_suppression(self):
        store=Store(':memory:')
        self.addCleanup(store.db.close)
        detector=Detector()
        detector.policy[1]['allow']=['alice']
        events=[ev(4624,i,logon_type=10,target_username=u) for i,u in enumerate(['Alice','Bob','Bob'],1)]
        self.assertEqual([a.evidence[0]['record_id'] for a in store.ingest_batch('Security',events,detector)],[2])
