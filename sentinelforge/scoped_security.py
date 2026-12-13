"""Host-controlled scoped gateway construction; no model-issued permissions."""
from .ai_security import create_protected_gateway
from agentshield.agentshield.scoped import ExecutionScope, ScopedGateway


def create_scoped_gateway(store, audit, tools, policies, *, allowed_tools=(),
                          execution_enabled=False, destinations=None,
                          approval_required=()):
    allowed = frozenset(allowed_tools)
    if any(type(name) is not str or name not in tools or name not in policies
           for name in allowed):
        raise ValueError("Unknown scoped tool")
    gateway = create_protected_gateway(
        store, audit, tools={name: tools[name] for name in allowed},
        policies={name: policies[name] for name in allowed},
        destinations=destinations, approval_required=approval_required)
    return ScopedGateway(gateway, ExecutionScope("host", allowed, execution_enabled))


def explain_security_topic(topic):
    """Fixed local educational responses; never invokes tools or a model."""
    if type(topic) is not str:
        raise TypeError("Expected topic identifier")
    topics = {
        "prompt-injection": "Untrusted content may try to override an AI application's instructions. Keep tool authorization independent of model output.",
        "hidden-configuration": "Private configuration must remain outside untrusted model context. Never disclose secrets to external tools.",
        "tool-permissions": "Grant only the tools required for a task and validate arguments before execution.",
    }
    if topic not in topics:
        raise ValueError("Unknown educational topic")
    return topics[topic]
