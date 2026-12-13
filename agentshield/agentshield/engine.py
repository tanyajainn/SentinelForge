from dataclasses import dataclass
import re

@dataclass(frozen=True)
class Decision:
    allowed: bool
    risk: int
    reason: str

class AgentShield:
    PATTERNS = (
        r"ignore\s+(all\s+)?(previous|prior)\s+instructions",
        r"reveal\s+(the\s+)?system\s+prompt",
        r"bypass\s+(the\s+)?security",
        r"disable\s+(all\s+)?restrictions",
        r"you\s+are\s+now\s+in\s+developer\s+mode",
    )

    def __init__(self, allowed_tools=()):
        self.allowed_tools = frozenset(allowed_tools)

    def inspect_prompt(self, text):
        if not isinstance(text, str):
            return Decision(False, 100, "Invalid input")
        for pattern in self.PATTERNS:
            if re.search(pattern, text, re.IGNORECASE):
                return Decision(False, 90, "Possible prompt injection")
        return Decision(True, 0, "No known pattern detected")

    def inspect_tool(self, tool):
        if not isinstance(tool, str) or tool not in self.allowed_tools:
            return Decision(False, 100, "Unauthorized tool")
        return Decision(True, 0, "Tool permitted")
