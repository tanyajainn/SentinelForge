import unittest
import test_advanced as fixtures
from test_advanced import event, has_rule
from sentinelforge.advanced import ipv6_source

class DistributedTests(unittest.TestCase):
    setUp = fixtures.AdvancedTests.setUp
    tearDown = fixtures.AdvancedTests.tearDown
    ingest = fixtures.AdvancedTests.ingest

    def test_distributed(self):
        a = self.ingest(*[event(n,4625,source_ip=['8.8.8.8','1.1.1.1','9.9.9.9'][n%3],target_username='alice') for n in range(1,6)])
        self.assertEqual(sum(has_rule(x,'distributed-account-failures') for x in a),1)

    def test_ipv6(self):
        a = self.ingest(*[event(n,4625,source_ip='2001:4860:4860::8888',target_username='alice') for n in range(1,6)])
        self.assertTrue(any(has_rule(x,'ipv6-account-failures') for x in a))

    def test_invalid_ipv6(self):
        for value in ('::1','::','ff02::1','fe80::1','::ffff:8.8.8.8','bad'):
            self.assertIsNone(ipv6_source(value))

    def test_slow(self):
        a = self.ingest(*[event(n,4625,seconds=n*900,source_ip='8.8.8.8',target_username='alice') for n in range(1,13)])
        self.assertTrue(any(has_rule(x,'slow-account-failures') for x in a))

    def test_no_repeat(self):
        a = self.ingest(*[event(n,4625,source_ip=['8.8.8.8','1.1.1.1','9.9.9.9'][n%3],target_username='alice') for n in range(1,9)])
        self.assertEqual(sum(has_rule(x,'distributed-account-failures') for x in a),1)
