from .context import ContextualGateway
from .engine import Decision
from .privacy import detect_sensitive
from .approval import ApprovalStore

import math


def _snapshot(value, depth=0, budget=None):
    """Copy exact JSON types only, with bounded nesting and item count."""
    if budget is None:
        budget = [10000]
    budget[0] -= 1
    if depth > 32 or budget[0] < 0:
        raise ValueError("Request too complex")
    kind = type(value)
    if kind is dict:
        result = {}
        for key, item in value.items():
            if type(key) is not str or len(key) > 4096:
                raise ValueError("Invalid key")
            result[key] = _snapshot(item, depth + 1, budget)
        return result
    if kind is list:
        return [_snapshot(item, depth + 1, budget) for item in value]
    if kind is str and len(value) <= 4096:
        return value
    if kind is int and value.bit_length() <= 4096:
        return value
    if kind is float and math.isfinite(value):
        return value
    if kind is bool or value is None:
        return value
    raise ValueError("Unsupported argument")


class ProtectedGateway(ContextualGateway):
    def __init__(self, tools, policies, audit, destinations,
                 approval_required=()):
        super().__init__(tools, policies, audit, destinations)
        self.approval_required = frozenset(approval_required)
        self.approvals = ApprovalStore()

    def execute(self, tool, arguments, approval=None):
        # Accept only JSON-shaped data and detach it from caller-owned objects.
        # Reject custom objects before invoking serialization or policy checks.
        try:
            if type(tool) is not str or type(arguments) is not dict:
                raise ValueError("Invalid request")
            arguments = _snapshot(arguments)
        except (ValueError, RecursionError, RuntimeError):
            self.audit.record(Decision(False, 100, "Invalid tool request"))
            raise PermissionError("Invalid tool request") from None
        decision = self.evaluate(tool, arguments)

        if decision.allowed and tool in self.approval_required:
            if type(approval) is not str or not self.approvals.consume(approval, tool, arguments):
                decision = Decision(False, 100, "Approval required")

        self.audit.record(decision)

        if not decision.allowed:
            raise PermissionError(decision.reason)

        result = self.tools[tool](**arguments)

        if type(result) is not str or len(result) > 65536:
            self.audit.record(
                Decision(False, 90, "Unsupported tool output")
            )
            raise PermissionError("Unsupported tool output")

        if detect_sensitive(result):
            self.audit.record(
                Decision(False, 95, "Sensitive tool output")
            )
            raise PermissionError("Sensitive tool output")

        output_decision = self.shield.inspect_prompt(result)
        if not output_decision.allowed:
            self.audit.record(
                Decision(False, 90, "Suspicious tool output")
            )
            raise PermissionError("Suspicious tool output")

        return {"trust": "untrusted", "content": result}
