import unittest
from agentshield.protected import ProtectedGateway, _snapshot


class Audit:
    def __init__(self):
        self.records = []

    def record(self, decision):
        self.records.append(decision)


class GatewayHardeningTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.audit = Audit()
        self.gateway = ProtectedGateway(
            tools={"search": self.search}, policies={"search": {"query": str}},
            audit=self.audit, destinations={}, approval_required=("search",))

    def search(self, query):
        self.calls.append(query)
        return "Safe result"

    def test_invalid_approval_type(self):
        with self.assertRaises(PermissionError):
            self.gateway.execute("search", {"query": "hello"}, approval=[])
        self.assertEqual(self.calls, [])
        self.assertFalse(self.audit.records[-1].allowed)

    def test_invalid_tool_type(self):
        with self.assertRaises(PermissionError):
            self.gateway.execute([], {"query": "hello"})
        self.assertEqual(self.calls, [])

    def test_custom_argument_rejected(self):
        class Custom(str):
            pass
        with self.assertRaises(PermissionError):
            self.gateway.execute("search", {"query": Custom("hello")})
        self.assertEqual(self.calls, [])

    def test_cycle_rejected(self):
        data = []
        data.append(data)
        with self.assertRaises(PermissionError):
            self.gateway.execute("search", {"query": data})
        self.assertEqual(self.calls, [])

    def test_snapshot_detaches_nested_data(self):
        original = {"items": [{"name": "original"}]}
        copied = _snapshot(original)
        original["items"][0]["name"] = "changed"
        self.assertEqual(copied["items"][0]["name"], "original")

    def test_nonfinite_rejected(self):
        with self.assertRaises(ValueError):
            _snapshot(float("nan"))

    def test_approval_single_use(self):
        args = {"query": "hello"}
        token = self.gateway.approvals.issue("search", args)
        self.gateway.execute("search", args, approval=token)
        with self.assertRaises(PermissionError):
            self.gateway.execute("search", args, approval=token)
        self.assertEqual(self.calls, ["hello"])

    def test_modified_approval_arguments(self):
        token = self.gateway.approvals.issue("search", {"query": "hello"})
        with self.assertRaises(PermissionError):
            self.gateway.execute("search", {"query": "different"}, approval=token)
        self.assertEqual(self.calls, [])
