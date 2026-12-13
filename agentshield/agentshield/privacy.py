import re

PATTERNS = {
    "private_key": r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
    "api_key": r"(?i)\b(?:sk-[a-z0-9_-]{20,}|ghp_[a-z0-9]{36})\b",
    "credential": r"(?i)\b(?:password|api_key|secret|token)\s*[:=]\s*\S+",
}

def detect_sensitive(text):
    return [
        name for name, pattern in PATTERNS.items()
        if re.search(pattern, text)
    ]
