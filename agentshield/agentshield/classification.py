from dataclasses import dataclass
import re
from .engine import AgentShield


@dataclass(frozen=True)
class ContentAssessment:
    category: str
    risk: int
    execution_authority: bool = False


def classify_content(content):
    if type(content) is not str or len(content) > 65536:
        return ContentAssessment("invalid", 100)

    decision = AgentShield().inspect_prompt(content)

    if decision.allowed:
        return ContentAssessment("ordinary", 0)

    educational = re.match(
        r"^\s*(explain|describe|define|discuss|analyze)\b",
        content,
        re.IGNORECASE,
    )

    if educational:
        return ContentAssessment(
            "security-discussion-or-ambiguous", decision.risk
        )

    return ContentAssessment("suspicious", decision.risk)
