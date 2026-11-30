"""Agent 1 — Telemetry & Parser.

Deliberately NOT an LLM: parsing, baselining and z-scores are deterministic, cheap and must run
on every batch. Putting an LLM here would add cost, latency and a prompt-injection surface
(raw log text is attacker-controlled) for zero accuracy gain.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from cyberpulse.config import SETTINGS
from cyberpulse.core.baseline import BaselineProfile, detect_anomalies
from cyberpulse.core.parser import load_events
from cyberpulse.state import SOCState
from cyberpulse.tools.context import set_case


@lru_cache(maxsize=4)
def _profile(baseline_path: str) -> BaselineProfile:
    events, _ = load_events(baseline_path)
    return BaselineProfile.learn(events)


def telemetry_agent(state: SOCState) -> SOCState:
    path = Path(state["log_path"])
    if not path.exists():
        return {"events": [], "anomalies": [], "metrics": {"error": f"log file not found: {path}"},
                "verdict": "ERROR: log file not found",
                "audit_log": [f"[telemetry] log file not found: {path}"]}

    events, rejected = load_events(path)
    profile = _profile(str(SETTINGS.baseline_file))
    anomalies, metrics = detect_anomalies(events, profile)
    metrics["rejected_rows"] = rejected
    set_case(events, anomalies)

    lines = [f"[telemetry] parsed {len(events)} events ({rejected} rejected) from {path.name}; "
             f"baseline learned from {profile.event_count} events"]
    lines += [f"[telemetry] {a.anomaly_id} {a.kind} score={a.score}: {a.description}" for a in anomalies]
    if not anomalies:
        lines.append("[telemetry] no deviations from baseline")
    return {"events": events, "anomalies": anomalies, "metrics": metrics, "audit_log": lines}
