import unittest
import tempfile
from pathlib import Path
from agentshield.audit import AuditLog
from agentshield.context import ContextualGateway
from agentshield.policy import DestinationPolicy

class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.policy = DestinationPolicy(frozenset({"example.com"}))

    def test_allowed(self):
        self.assertTrue(self.policy.permits("https://example.com/docs"))

    def test_external_host(self):
        self.assertFalse(self.policy.permits("https://other.example"))

    def test_http_denied(self):
        self.assertFalse(self.policy.permits("http://example.com"))

    def test_credentials_denied(self):
        self.assertFalse(self.policy.permits("https://user@example.com"))

    def test_subdomain_denied(self):
        self.assertFalse(self.policy.permits("https://sub.example.com"))

    def test_invalid_port(self):
        self.assertFalse(self.policy.permits("https://example.com:8080"))

    def test_invalid_input(self):
        self.assertFalse(self.policy.permits(None))

    def test_enforcement(self):
        with tempfile.TemporaryDirectory() as tmp:
            audit = AuditLog(Path(tmp) / "audit.db")
            calls = []
            gateway = ContextualGateway(
                {"fetch": lambda url: calls.append(url)},
                {"fetch": {"url": str}},
                audit,
                {"fetch": self.policy}
            )
            with self.assertRaises(PermissionError):
                gateway.execute("fetch", {"url": "https://other.example"})
            self.assertEqual(calls, [])
            gateway.execute("fetch", {"url": "https://example.com"})
            self.assertEqual(len(calls), 1)
            self.assertEqual(audit.count(), 2)
