import hashlib
import json
import secrets
import time
from threading import Lock

class ApprovalStore:
    def __init__(self):
        self._pending = {}
        self._lock = Lock()

    def fingerprint(self, tool, arguments):
        payload = json.dumps(
            [tool, arguments], sort_keys=True,
            separators=(",", ":"), allow_nan=False
        )
        return hashlib.sha256(payload.encode()).hexdigest()

    def issue(self, tool, arguments, ttl=60):
        if not 0 < ttl <= 300:
            raise ValueError("Invalid approval lifetime")
        token = secrets.token_urlsafe(32)
        fingerprint = self.fingerprint(tool, arguments)
        with self._lock:
            now = time.monotonic()
            self._pending = {
                k: v for k, v in self._pending.items()
                if v[1] > now
            }
            self._pending[token] = (fingerprint, now + ttl)
        return token

    def consume(self, token, tool, arguments):
        if type(token) is not str:
            return False
        fingerprint = self.fingerprint(tool, arguments)
        with self._lock:
            record = self._pending.pop(token, None)
        if record is None:
            return False
        expected, expiry = record
        return (
            time.monotonic() < expiry
            and secrets.compare_digest(expected, fingerprint)
        )
