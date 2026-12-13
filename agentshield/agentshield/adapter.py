from .protected import ProtectedGateway

class AgentAdapter:
    """Adapter for structured AI agent tool calls."""

    def __init__(self, gateway):
        if not isinstance(gateway, ProtectedGateway):
            raise TypeError("ProtectedGateway required")
        self._gateway = gateway

    def invoke(self, call, approval=None):
        if type(call) is not dict:
            raise PermissionError("Invalid tool call")
        if set(call) != {"name", "arguments"}:
            raise PermissionError("Invalid tool call fields")
        return self._gateway.execute(
            call["name"], call["arguments"], approval
        )
