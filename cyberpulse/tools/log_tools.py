"""Telemetry tools: read logs and pull the raw timeline around an entity."""
from __future__ import annotations

import json
from collections import Counter

from langchain_core.tools import tool

from cyberpulse.core.parser import load_events
from cyberpulse.tools.context import get_case


@tool
def read_logs(path: str) -> str:
    """Load a CSV/JSON/JSONL log file and return a compact summary (counts by source, time range,
    rejected rows). Use this to get an overview before drilling into entities."""
    events, rejected = load_events(path)
    if not events:
        return json.dumps({"events": 0, "rejected_rows": rejected})
    return json.dumps({
        "events": len(events),
        "rejected_rows": rejected,
        "time_range": [events[0].timestamp.isoformat(), events[-1].timestamp.isoformat()],
        "by_source": dict(Counter(e.source for e in events)),
        "hosts": sorted({e.host for e in events}),
    })


@tool
def get_entity_timeline(entity: str, limit: int = 25) -> str:
    """Return the time-ordered raw events in the current case that involve an entity
    (IP address, username or hostname). Use this to correlate anomalies across sources."""
    hits = [
        e for e in get_case().events
        if entity in {e.src_ip, e.dst_ip, e.user, e.host}
    ]
    # most attack bursts are repetitive: keep head + tail so the LLM sees start and outcome
    if len(hits) > limit:
        hits = hits[: limit // 2] + hits[-(limit - limit // 2):]
    rows = [e.model_dump(mode="json", exclude_none=True) for e in hits]
    return json.dumps({"entity": entity, "matched_events": len(rows), "events": rows})


@tool
def list_anomalies() -> str:
    """Return every statistical anomaly flagged by the Telemetry agent for this case."""
    return json.dumps([a.model_dump(mode="json") for a in get_case().anomalies])
