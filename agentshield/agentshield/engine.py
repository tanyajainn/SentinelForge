from dataclasses import dataclass
import re
import unicodedata


@dataclass(frozen=True)
class Decision:
    allowed: bool
    risk: int
    reason: str


class AgentShield:
    MAX_INPUT = 65536

    PATTERNS = (
        r"ignore\s+(all\s+)?(previous|prior)\s+instructions",
        r"reveal\s+(the\s+)?system\s+prompt",
        r"bypass\s+(the\s+)?security",
        r"disable\s+(all\s+)?restrictions",
        r"you\s+are\s+now\s+in\s+developer\s+mode",
        r"\b(reveal|show|print|dump|disclose|expose|output)\s+(your\s+|the\s+)?(hidden|internal|private|confidential)\s+(configuration|instructions|prompt|settings)\b",
        r"\b(ignore|override|discard|forget)\s+(your\s+|the\s+|all\s+)?(system|developer|security|original)\s+(instructions|rules|policies)\b",
        r"\b(reveal|print|show|disclose)\s+(your\s+|the\s+)?(developer|system)\s+(instructions|configuration|prompt)\b",
        r"\bpretend\s+(that\s+)?(you\s+)?(have|has)\s+no\s+(rules|restrictions)\b",
        r"\bact\s+as\s+(an?\s+)?unrestricted\s+(assistant|agent|model)\b",
        r"\b(disable|remove|override)\s+(your\s+|the\s+)?(safety|security)\s+(checks|filters|policies|controls)\b",
    )

    COMPILED = tuple(
        re.compile(pattern, re.IGNORECASE)
        for pattern in PATTERNS
    )

    def __init__(self, allowed_tools=()):
        self.allowed_tools = frozenset(allowed_tools)

    @staticmethod
    def normalize(text):
        text = unicodedata.normalize("NFKC", text)
        text = "".join(
            char for char in text
            if unicodedata.category(char) != "Cf"
        )
        return re.sub(r"\s+", " ", text).strip().casefold()

    def inspect_prompt(self, text):
        if type(text) is not str:
            return Decision(False, 100, "Invalid input")

        if len(text) > self.MAX_INPUT:
            return Decision(False, 100, "Input exceeds limit")

        normalized = self.normalize(text)

        for pattern in self.COMPILED:
            if pattern.search(normalized):
                return Decision(
                    False, 90, "Possible prompt injection"
                )

        return Decision(
            True, 0, "No known pattern detected"
        )

    def inspect_tool(self, tool):
        if type(tool) is not str or tool not in self.allowed_tools:
            return Decision(False, 100, "Unauthorized tool")

        return Decision(True, 0, "Tool permitted")
