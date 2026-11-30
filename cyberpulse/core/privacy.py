"""Privacy-by-design: pseudonymise personal and internal identifiers before LLM calls.

What the LLM sees            What stays on-prem
  USER_1, HOST_2, INT_IP_3     alice, WS-03, 10.0.1.13

External IPs are kept: they are not personal data of your staff and the analyst needs them
for threat-intel lookups. The mapping lives only in process memory and is reversed on the
LLM's answer, so the Antibody agent acts on real identifiers.
"""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterable

from cyberpulse.state import Anomaly, LogEvent

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# never pseudonymise these: they are vocabulary, not identities
_STOPWORDS = {"root", "admin", "administrator", "system", "none", "null", "unknown", "test", "ubuntu",
              "support", "user", "default", "guest"}


def _is_internal(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


@dataclass
class Redactor:
    forward: dict[str, str] = field(default_factory=dict)   # real -> token
    counters: dict[str, int] = field(default_factory=dict)

    # ------------------------------------------------------------------ building the map
    def _token(self, real: str, kind: str) -> str:
        if real not in self.forward:
            self.counters[kind] = self.counters.get(kind, 0) + 1
            self.forward[real] = f"{kind}_{self.counters[kind]}"
        return self.forward[real]

    def learn(self, events: Iterable[LogEvent] = (), anomalies: Iterable[Anomaly] = ()) -> "Redactor":
        for e in events:
            if e.user and e.user.lower() not in _STOPWORDS:
                self._token(e.user, "USER")
            if e.host:
                self._token(e.host, "HOST")
            for ip in (e.src_ip, e.dst_ip):
                if ip and _is_internal(ip):
                    self._token(ip, "INT_IP")
        for a in anomalies:
            user = a.evidence.get("user")
            if isinstance(user, str) and user.lower() not in _STOPWORDS:
                self._token(user, "USER")
            if a.host:
                self._token(a.host, "HOST")
        return self

    @property
    def reverse(self) -> dict[str, str]:
        return {v: k for k, v in self.forward.items()}

    # ------------------------------------------------------------------ applying it
    def redact(self, text: str) -> str:
        if not self.forward:
            return text
        text = _IP_RE.sub(lambda m: self.forward.get(m.group(0), m.group(0)), text)
        # longest first so "WS-03" wins over "WS"
        for real in sorted((k for k in self.forward if not _IP_RE.fullmatch(k)), key=len, reverse=True):
            text = re.sub(rf"(?<![\w-]){re.escape(real)}(?![\w-])", self.forward[real], text)
        return text

    def restore(self, text: str) -> str:
        rev = self.reverse
        if not rev:
            return text
        return re.sub(r"\b(?:USER|HOST|INT_IP)_\d+\b", lambda m: rev.get(m.group(0), m.group(0)), text)

    def restore_obj(self, obj: Any) -> Any:
        """Deep-restore every string in a JSON-like structure (LLM tool args, model output)."""
        return json.loads(self.restore(json.dumps(obj)))

    @property
    def stats(self) -> dict[str, int]:
        return dict(self.counters)


class NullRedactor(Redactor):
    """Used when CP_REDACT_PII=false."""

    def redact(self, text: str) -> str:
        return text

    def restore(self, text: str) -> str:
        return text
