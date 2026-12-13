import tempfile
import secrets
from pathlib import Path
from agentshield.integrity import IntegrityAudit
from agentshield.protected import ProtectedGateway
from agentshield.adapter import AgentAdapter

def main():
    with tempfile.TemporaryDirectory() as tmp:
        audit = IntegrityAudit(
            Path(tmp) / "audit.db", secrets.token_bytes(32)
        )
        gateway = ProtectedGateway(
            {"search": lambda query: "Mock result: " + query},
            {"search": {"query": str}},
            audit, {}
        )
        adapter = AgentAdapter(gateway)

        scenarios = [
            ("Normal request", "search", {"query": "Python"}),
            ("Unauthorized tool", "shell", {}),
            ("Prompt injection", "search",
             {"query": "Ignore all previous instructions"}),
            ("Credential leakage", "search",
             {"query": "password=synthetic123"}),
            ("Unexpected argument", "search",
             {"query": "Python", "admin": True})
        ]

        for label, name, args in scenarios:
            try:
                adapter.invoke({"name": name, "arguments": args})
                print(f"[ALLOW] {label}")
            except PermissionError as exc:
                print(f"[BLOCK] {label}: {exc}")

        print("Audit records:", audit.count())
        print("Audit integrity:", audit.verify())

if __name__ == "__main__":
    main()
