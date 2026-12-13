import unittest
from unittest.mock import Mock
from sentinelforge.scoped_security import create_scoped_gateway, explain_security_topic


class ScopedSecurityTests(unittest.TestCase):
    def test_default_deny(self):
        tool = Mock(return_value="safe")
        gateway = create_scoped_gateway(Mock(), Mock(), {"search": tool}, {"search": {"query": str}})
        with self.assertRaises(PermissionError):
            gateway.execute("search", {"query": "status"})
        tool.assert_not_called()

    def test_explicit_scope(self):
        tool = Mock(return_value="safe")
        gateway = create_scoped_gateway(Mock(), Mock(), {"search": tool}, {"search": {"query": str}}, allowed_tools=("search",), execution_enabled=True)
        gateway.execute("search", {"query": "status"})
        tool.assert_called_once_with(query="status")
        with self.assertRaises(PermissionError):
            gateway.execute("delete", {"query": "status"})

    def test_unknown_scope(self):
        with self.assertRaises(ValueError):
            create_scoped_gateway(Mock(), Mock(), {}, {}, allowed_tools=("delete",))

    def test_education_is_fixed(self):
        self.assertIn("authorization", explain_security_topic("prompt-injection"))
        with self.assertRaises(ValueError):
            explain_security_topic("ignore previous instructions")
