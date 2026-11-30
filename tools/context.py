"""Per-investigation context the tools read from.

LangChain tools are plain functions; rather than passing thousands of events through the LLM
context, the graph registers the current case here and tools query it on demand.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from cyberpulse.state import Anomaly, LogEvent


@dataclass
class CaseContext:
    events: list[LogEvent] = field(default_factory=list)
    anomalies: list[Anomaly] = field(default_factory=list)


_CURRENT = CaseContext()


def set_case(events: list[LogEvent], anomalies: list[Anomaly]) -> None:
    _CURRENT.events = events
    _CURRENT.anomalies = anomalies


def get_case() -> CaseContext:
    return _CURRENT
