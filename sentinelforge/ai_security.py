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
