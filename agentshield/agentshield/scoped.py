from dataclasses import dataclass
from .engine import Decision


@dataclass(frozen=True)
class ExecutionScope:
    name: str
    allowed_tools: frozenset
    execution_enabled: bool = False

    def __post_init__(self):
        if type(self.allowed_tools) is not frozenset:
            raise TypeError("Expected immutable tool permissions")
        if type(self.execution_enabled) is not bool:
            raise TypeError("Invalid execution permission")


class ScopedGateway:
    def __init__(self, gateway, scope):
        if type(scope) is not ExecutionScope:
            raise TypeError("Invalid execution scope")
        self._gateway = gateway
        self._scope = scope

    def execute(self, tool, arguments, approval=None):
        if (
            not self._scope.execution_enabled
            or type(tool) is not str
            or tool not in self._scope.allowed_tools
        ):
            decision = Decision(
                False, 100, "Execution scope denied"
            )
            self._gateway.audit.record(decision)
            raise PermissionError(decision.reason)

        return self._gateway.execute(
            tool, arguments, approval=approval
        )

    @staticmethod
    def untrusted_content(content):
        if type(content) is not str:
            raise TypeError("Invalid content")
        if len(content) > 65536:
            raise ValueError("Content exceeds limit")

        return {
            "trust": "untrusted",
            "execution_authority": False,
            "content": content,
        }
