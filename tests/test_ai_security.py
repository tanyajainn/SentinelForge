import unittest
from unittest.mock import Mock
from agentshield.agentshield.engine import Decision
from sentinelforge.ai_security import AISecurityAudit

class TestAISecurityIntegration(unittest.TestCase):

    def setUp(self):
        self.store = Mock()
        self.audit = Mock()
        self.bridge = AISecurityAudit(self.store, self.audit)

    def test_allowed_decision(self):
        decision = Decision(True, 0, "Allowed")
        self.bridge.record(decision)
        self.audit.record.assert_called_once_with(decision)
        self.store.save_alert.assert_not_called()

    def test_blocked_decision(self):
        decision = Decision(False, 100, "Blocked")
        self.bridge.record(decision)
        self.audit.record.assert_called_once_with(decision)
        self.store.save_alert.assert_called_once()
        alert = self.store.save_alert.call_args.args[0]
        self.assertEqual(alert.severity, "critical")
        self.assertEqual(alert.rule, "ai-security-policy-violation")

    def test_sensitive_reason_not_forwarded(self):
        decision = Decision(False, 90, "private-test-secret")
        self.bridge.record(decision)
        alert = self.store.save_alert.call_args.args[0]
        self.assertNotIn("private-test-secret", repr(alert))

if __name__ == "__main__":
    unittest.main()

class TestRealAlertPersistence(unittest.TestCase):

    def test_blocked_decision_persisted(self):
        import tempfile
        import json
        from pathlib import Path
        from sentinelforge.core import Store

        with tempfile.TemporaryDirectory() as directory:
            store = Store(str(Path(directory) / "test.db"))
            try:
                audit = Mock()
                bridge = AISecurityAudit(store, audit)

                bridge.record(
                    Decision(False, 100, "private-test-secret")
                )

                row = store.db.execute(
                    "SELECT severity, rule, payload FROM alerts"
                ).fetchone()

                self.assertIsNotNone(row)
                self.assertEqual(row[0], "critical")
                self.assertEqual(
                    row[1], "ai-security-policy-violation"
                )
                self.assertNotIn("private-test-secret", row[2])
                self.assertEqual(
                    json.loads(row[2])["title"],
                    "AI security policy violation"
                )
            finally:
                store.db.close()

class TestRealAlertPersistence(unittest.TestCase):

    def test_blocked_decision_persisted(self):
        import tempfile
        import json
        from pathlib import Path
        from sentinelforge.core import Store

        with tempfile.TemporaryDirectory() as directory:
            store = Store(str(Path(directory) / "test.db"))
            try:
                audit = Mock()
                bridge = AISecurityAudit(store, audit)

                bridge.record(
                    Decision(False, 100, "private-test-secret")
                )

                row = store.db.execute(
                    "SELECT severity, rule, payload FROM alerts"
                ).fetchone()

                self.assertIsNotNone(row)
                self.assertEqual(row[0], "critical")
                self.assertEqual(
                    row[1], "ai-security-policy-violation"
                )
                self.assertNotIn("private-test-secret", row[2])
                self.assertEqual(
                    json.loads(row[2])["title"],
                    "AI security policy violation"
                )
            finally:
                store.db.close()
