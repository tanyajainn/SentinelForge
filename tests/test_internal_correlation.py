import unittest
import test_advanced as fixtures
from test_advanced import event, has_rule

class InternalTests(unittest.TestCase):
    setUp = fixtures.AdvancedTests.setUp
    tearDown = fixtures.AdvancedTests.tearDown
    ingest = fixtures.AdvancedTests.ingest
    def test_internal_spray_advisory(self):
        alerts = self.ingest(*[event(n, 4625, source_ip='10.1.2.3', target_username=f'u{n}') for n in range(1,6)])
        self.assertTrue(any(has_rule(a, 'internal-password-spray') for a in alerts))
        self.assertFalse(any(a.rule == 'event-4625-source' for a in alerts))

    def test_internal_account(self):
        alerts = self.ingest(*[event(n, 4625, source_ip='192.168.1.3', target_username='alice') for n in range(1,6)])
        self.assertTrue(any(has_rule(a, 'internal-account-failures') for a in alerts))
