import tempfile
import unittest
from pathlib import Path
from sentinelforge.enrollment import Registry

class EnrollmentTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.registry=Registry(Path(self.tmp.name)/'registry.db')
        self.token=self.registry.enroll('lab-01')
        self.event=dict(event_id='1',stamp='2026-12-13T00:00:00Z',severity='high',rule='event-4625')
    def test_dedup(self):
        self.assertEqual(self.registry.ingest(self.token,[self.event]),1)
        self.assertEqual(self.registry.ingest(self.token,[self.event]),0)
    def test_heartbeat(self):
        self.assertEqual(self.registry.offline(),['lab-01'])
        self.registry.ingest(self.token,[])
        self.assertEqual(self.registry.offline(),[])
    def test_revocation(self):
        self.registry.revoke('lab-01')
        with self.assertRaises(PermissionError): self.registry.ingest(self.token,[])
    def test_privacy(self):
        with self.assertRaises(ValueError): self.registry.ingest(self.token,[dict(self.event,username='private')])
    def test_invalid_token(self):
        with self.assertRaises(PermissionError): self.registry.ingest('x'*43,[])
    def test_device_isolation(self):
        other=self.registry.enroll('lab-02')
        self.assertEqual(self.registry.ingest(self.token,[self.event]),1)
        self.assertEqual(self.registry.ingest(other,[self.event]),1)
