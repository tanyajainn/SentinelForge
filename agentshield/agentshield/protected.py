from .context import ContextualGateway
from .engine import Decision
from .privacy import detect_sensitive
from .approval import ApprovalStore

class ProtectedGateway(ContextualGateway):
    def __init__(self, tools, policies, audit, destinations,
                 approval_required=()):
        super().__init__(tools, policies, audit, destinations)
        self.approval_required = frozenset(approval_required)
        self.approvals = ApprovalStore()

    def execute(self, tool, arguments, approval=None):
        if type(arguments) is dict:
            arguments = dict(arguments)

        decision = self.evaluate(tool, arguments)

        if decision.allowed and tool in self.approval_required:
            if not self.approvals.consume(approval, tool, arguments):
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
