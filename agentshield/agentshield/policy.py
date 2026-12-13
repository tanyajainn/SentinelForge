from urllib.parse import urlsplit
from dataclasses import dataclass

@dataclass(frozen=True)
class DestinationPolicy:
    allowed_hosts: frozenset

    def permits(self, url):
        if type(url) is not str:
            return False
        if any(ord(c) < 33 or ord(c) == 127 for c in url):
            return False
        if "\\" in url:
            return False
        try:
            parsed = urlsplit(url)
            return (
                parsed.scheme == "https"
                and parsed.hostname in self.allowed_hosts
                and parsed.username is None
                and parsed.password is None
                and parsed.port in (None, 443)
                and not parsed.fragment
            )
        except ValueError:
            return False
