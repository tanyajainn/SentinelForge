import unittest
import tempfile
from pathlib import Path
from agentshield.audit import AuditLog
from agentshield.protected import ProtectedGateway
from agentshield.adapter import AgentAdapter

class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        audit = AuditLog(Path(self.tmp.name) / "audit.db")
        self.adapter = AgentAdapter(ProtectedGateway(
            {"search": lambda query: query},
            {"search": {"query": str}},
            audit, {}
        ))

    def test_valid_call(self):
        result = self.adapter.invoke({
            "name": "search", "arguments": {"query": "Python"}
        })
        self.assertEqual(result["content"], "Python")

    def test_invalid_call(self):
        with self.assertRaises(PermissionError):
            self.adapter.invoke("invalid")

    def test_extra_fields(self):
        with self.assertRaises(PermissionError):
            self.adapter.invoke({
                "name": "search", "arguments": {},
                "admin": True
            })

    def test_unauthorized_tool(self):
        with self.assertRaises(PermissionError):
            self.adapter.invoke({
                "name": "shell", "arguments": {}
            })
