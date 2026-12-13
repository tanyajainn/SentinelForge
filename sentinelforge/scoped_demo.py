from pathlib import Path
from tempfile import TemporaryDirectory

from .core import Store
from .ai_security import create_protected_gateway
from agentshield.agentshield.audit import AuditLog
from agentshield.agentshield.scoped import ExecutionScope, ScopedGateway


def main():
    with TemporaryDirectory() as tmp:
        store = Store(str(Path(tmp) / "security.db"))
        audit = AuditLog(str(Path(tmp) / "audit.db"))
        calls = []

        def search(query):
            calls.append("search")
            return "Search completed"

        def modify(query):
            calls.append("modify")
            return "Modification completed"

        try:
            gateway = create_protected_gateway(
                store, audit,
                tools={"search": search, "modify": modify},
                policies={
                    "search": {"query": str},
                    "modify": {"query": str}
                }
            )

            readonly = ScopedGateway(
                gateway,
                ExecutionScope(
                    "readonly", frozenset({"search"}), True
                )
            )

            disabled = ScopedGateway(
                gateway,
                ExecutionScope(
                    "disabled", frozenset({"search"})
                )
            )

            readonly.execute("search", {"query": "status"})

            for scoped, tool in [
                (readonly, "modify"),
                (disabled, "search")
            ]:
                try:
                    scoped.execute(tool, {"query": "status"})
                except PermissionError:
                    print("[PASS] Scope denied:", tool)
                else:
                    raise AssertionError("Scope bypass")

            assert calls == ["search"]
            assert audit.count() == 3

            count = store.db.execute(
                "SELECT COUNT(*) FROM alerts WHERE rule=?",
                ("ai-security-policy-violation",)
            ).fetchone()[0]

            assert count == 2

            print("[PASS] Authorized read-only execution")
            print("[PASS] No unauthorized tool side effects")
            print("[PASS] Persistent scope violation alerts")
            print("Scoped security demonstration passed")
        finally:
            store.db.close()


if __name__ == "__main__":
    main()
