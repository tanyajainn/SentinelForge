"""Evidence baseline; expected failures intentionally document collector gaps."""
import unittest

from evaluation.detection_coverage_v2 import cases, evaluate, ev, run_events
from sentinelforge.core import RULES
from sentinelforge.advanced import RULE_META

KNOWN_COLLECTOR_MISSES = {
    'internal-account-failures',
    'internal-password-spray',
    'ipv6-account-failures',
    'ipv6-password-spray',
}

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

    def test_mock_collector_baseline_except_documented_misses(self):
        for row in cases():
            if row.rule not in KNOWN_COLLECTOR_MISSES:
                with self.subTest(rule=row.rule):
                    self.assertEqual(evaluate(row,True),(True,row.advisory))

    def test_benign_controls_for_documented_misses(self):
        for row in cases():
            if row.rule in KNOWN_COLLECTOR_MISSES:
                with self.subTest(rule=row.rule):
                    self.assertFalse(evaluate(row,True)[1])

    def test_successful_logon_alone_remains_context_only(self):
        self.assertNotIn('event-4624',run_events([ev(4624)],True))

    def _check_collector_positive(self, rule):
        row = next(row for row in cases() if row.rule == rule)
        self.assertTrue(evaluate(row, True)[0], f'{rule} lost in collector path')

    @unittest.expectedFailure
    def test_internal_account_collector_preserves_source(self):
        self._check_collector_positive('internal-account-failures')

    @unittest.expectedFailure
    def test_internal_spray_collector_preserves_source(self):
        self._check_collector_positive('internal-password-spray')

    @unittest.expectedFailure
    def test_ipv6_account_collector_preserves_source(self):
        self._check_collector_positive('ipv6-account-failures')

    @unittest.expectedFailure
    def test_ipv6_spray_collector_preserves_source(self):
        self._check_collector_positive('ipv6-password-spray')
