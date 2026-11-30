"""Threat-intel tools: MITRE ATT&CK lookup and IP reputation (offline, simulated feeds)."""
from __future__ import annotations

import json
from functools import lru_cache

from langchain_core.tools import tool

from cyberpulse.config import SETTINGS


@lru_cache(maxsize=1)
def _mitre() -> list[dict]:
    return json.loads((SETTINGS.data_dir / "mitre_attack.json").read_text(encoding="utf-8"))["techniques"]


@lru_cache(maxsize=1)
def _reputation() -> dict[str, dict]:
    data = json.loads((SETTINGS.data_dir / "ip_reputation.json").read_text(encoding="utf-8"))
    data.pop("_note", None)
    return data


def mitre_search(keywords: list[str], top_k: int = 4) -> list[dict]:
    """Plain-Python ranking used by both the tool and the offline fallback."""
    kws = [k.lower() for k in keywords]
    scored = []
    for t in _mitre():
        hay = " ".join(t["keywords"] + [t["name"].lower(), t["detection"].lower()])
        score = sum(1 for k in kws if k in hay)
        if score:
            scored.append((score, t))
    scored.sort(key=lambda s: -s[0])
    return [t for _, t in scored[:top_k]]


def ip_reputation(ip: str) -> dict:
    return _reputation().get(ip, {"reputation": "unknown", "score": None, "tags": []})


@tool
def query_mitre_context(keywords: list[str]) -> str:
    """Search the MITRE ATT&CK knowledge base. Pass anomaly kinds and observed artifacts as
    keywords (e.g. ["failed_login_spike", "ssh"] or ["rclone", "exfil_volume"]).
    Returns matching technique ids, tactics, detection notes and recommended mitigations."""
    hits = mitre_search(keywords)
    return json.dumps(hits or [{"note": "no matching technique; describe behaviour generically"}])


@tool
def lookup_ip_reputation(ip: str) -> str:
    """Look up an IP address in the threat-intel feed. Returns reputation, score (0-100) and tags."""
    return json.dumps({"ip": ip, **ip_reputation(ip)})
