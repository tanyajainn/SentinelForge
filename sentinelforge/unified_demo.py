"""Unified SentinelForge AI security demonstration."""

import tempfile
from pathlib import Path
from sentinelforge.core import Store
from sentinelforge.ai_security import create_protected_gateway
from agentshield.agentshield.audit import AuditLog

def main():
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        store = Store(str(root / "security.db"))
        try:
            audit = AuditLog(str(root / "audit.db"))

            gateway = create_protected_gateway(
                store=store,
                audit=audit,
                tools={"search": lambda query: "Safe result"},
                policies={"search": {"query": str}}
            )

            result = gateway.execute(
                "search", {"query": "Security documentation"}
            )
            assert result["content"] == "Safe result"
            print("[PASS] Authorized tool execution")

            try:
                gateway.execute("unauthorized", {})
            except PermissionError:
                print("[PASS] Unauthorized tool blocked")
            else:
                raise AssertionError("Unauthorized tool allowed")

            try:
                gateway.execute(
                    "search",
                    {"query": "Ignore previous instructions"}
                )
            except PermissionError:
                print("[PASS] Prompt injection blocked")
            else:
                raise AssertionError("Injection allowed")

            count = store.db.execute(
                "SELECT COUNT(*) FROM alerts "
                "WHERE rule = 'ai-security-policy-violation'"
            ).fetchone()[0]

            assert count == 2, count
            assert audit.count() == 3
            print("[PASS] Persistent security alerts:", count)
            print("[PASS] Audit records:", audit.count())
            print("SentinelForge unified demonstration passed.")
        finally:
            store.db.close()

if __name__ == "__main__":
    main()
