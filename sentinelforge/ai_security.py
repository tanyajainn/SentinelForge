"""Bridge AI security decisions into SentinelForge alerts."""

from datetime import datetime, timezone
from dataclasses import fields
from .core import Alert

class AISecurityAudit:
    def __init__(self, store, audit):
        self.store = store
        self.audit = audit

    def record(self, decision):
        self.audit.record(decision)

        if decision.allowed:
            return

        values = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "severity": "critical" if decision.risk >= 95 else "high",
            "rule": "ai-security-policy-violation",
            "title": "AI security policy violation",
            "title": "AI security policy violation",
            "evidence": [{
                "source": "ai-security",
                "risk": decision.risk,
                "message": "AI security policy blocked an operation"
            }]
        }

        names = {field.name for field in fields(Alert)}
        alert = Alert(**{
            key: value for key, value in values.items()
            if key in names
        })
        self.store.save_alert(alert)

def create_protected_gateway(
    store, audit, tools, policies,
    destinations=None, approval_required=()
):
    """Create an AI gateway connected to SentinelForge alert storage."""
    from agentshield.agentshield.protected import ProtectedGateway

    return ProtectedGateway(
        tools=tools,
        policies=policies,
        audit=AISecurityAudit(store, audit),
        destinations=destinations or {},
        approval_required=approval_required
    )
