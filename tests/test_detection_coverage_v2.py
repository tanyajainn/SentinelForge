"""Regression suite: all documented Windows detector/collector fixtures."""
import unittest

from evaluation.detection_coverage_v2 import cases, evaluate, ev, run_events
from sentinelforge.core import RULES
from sentinelforge.advanced import RULE_META

class DetectionCoverageTests(unittest.TestCase):
    def test_inventory_has_each_emitted_windows_detection_rule(self):
        names = [row.rule for row in cases()]
        expected = {f'event-{eid}' for eid in RULES if eid != 4624}
        expected |= set(RULE_META) | {'event-4625-source','correlation-logon-success',
                                      'correlation-new-privileged-account'}
        self.assertEqual(len(names),len(set(names)))
        self.assertEqual(set(names),expected)

    def test_detector_only_baseline(self):
        for row in cases():
            with self.subTest(rule=row.rule):
                self.assertEqual(evaluate(row),(True,row.advisory))

    def test_mock_collector_all_rules(self):
        for row in cases():
            with self.subTest(rule=row.rule):
                self.assertEqual(evaluate(row,True),(True,row.advisory))

    def test_successful_logon_alone_remains_context_only(self):
        self.assertNotIn('event-4624',run_events([ev(4624)],True))

    def _check_collector_positive(self, rule):
        row = next(row for row in cases() if row.rule == rule)
        self.assertTrue(evaluate(row, True)[0], f'{rule} lost in collector path')

    def test_internal_account_collector_preserves_source(self):
        self._check_collector_positive('internal-account-failures')

    def test_internal_spray_collector_preserves_source(self):
        self._check_collector_positive('internal-password-spray')

    def test_ipv6_account_collector_preserves_source(self):
        self._check_collector_positive('ipv6-account-failures')

    def test_ipv6_spray_collector_preserves_source(self):
        self._check_collector_positive('ipv6-password-spray')

    def test_advisory_sources_do_not_enter_response_path(self):
        from evaluation.detection_coverage_v2 import login
        from sentinelforge.attribution import safe_source_ip
        from sentinelforge.response import validate_ip
        from sentinelforge.containment import plan_containment
        for address in ('10.1.2.3','fd00::12','2001:4860:4860::8888'):
            with self.subTest(address=address):
                self.assertIsNone(safe_source_ip(address))
                with self.assertRaises(ValueError):
                    validate_ip(address)
                self.assertFalse(plan_containment(address, 50, 10, 4, True).approved)
                actual=run_events(login(5,address),True)
                self.assertNotIn('event-4625-source',actual)
                self.assertNotIn('event-4625',actual)
                self.assertTrue(any(rule.endswith('account-failures') for rule in actual))

    def test_collector_preserves_only_supported_addresses(self):
        import json
        from dataclasses import asdict
        from types import SimpleNamespace
        from unittest.mock import patch
        from sentinelforge.windows import fetch
        for value, expected in [
            ('10.1.2.3','10.1.2.3'), ('2001:4860:4860::8888','2001:4860:4860::8888'),
            ('fd00:0:0:0:0:0:0:12','fd00::12'), ('8.8.8.8','8.8.8.8'),
            ('::1',None),('::ffff:8.8.8.8',None),('fe80::1%3',None),
            ('224.0.0.1',None),('192.168.1.0/24',None),('not an ip',None),
            (167838211,None),(None,None),
        ]:
            with self.subTest(value=value):
                response=SimpleNamespace(returncode=0,stderr='',stdout=json.dumps([asdict(ev(4625,source_ip=value))]))
                with patch('sentinelforge.windows.subprocess.run',return_value=response):
                    self.assertEqual(fetch('Security',0)[0].source_ip,expected)
