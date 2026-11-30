"""Log ingestion: CSV / JSON / JSONL -> sanitized, validated `LogEvent`s."""
from __future__ import annotations

import csv
import json
import logging
import re
from pathlib import Path
from typing import Any, Iterable

from pydantic import ValidationError

from cyberpulse.state import LogEvent

log = logging.getLogger(__name__)

_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_MAX_FIELD_LEN = 2_000


def _sanitize(value: Any) -> Any:
    """Strip control chars and truncate. Log fields are attacker-controlled text that later
    reaches an LLM prompt, so we never pass them through raw."""
    if value is None:
        return None
    if isinstance(value, str):
        value = _CONTROL_CHARS.sub("", value).strip()
        if value == "":
            return None
        return value[:_MAX_FIELD_LEN]
    return value


def _iter_raw(path: Path) -> Iterable[dict[str, Any]]:
    suffix = path.suffix.lower()
    if suffix == ".csv":
        with path.open(newline="", encoding="utf-8") as f:
            yield from csv.DictReader(f)
    elif suffix == ".jsonl":
        with path.open(encoding="utf-8") as f:
            for n, line in enumerate(f, 1):
                if line.strip():
                    try:
                        yield json.loads(line)
                    except json.JSONDecodeError:
                        log.warning("skipping malformed JSON on line %d of %s", n, path.name)
    elif suffix == ".json":
        data = json.loads(path.read_text(encoding="utf-8"))
        yield from (data if isinstance(data, list) else data.get("events", []))
    else:
        raise ValueError(f"Unsupported log format: {suffix}")


def load_events(path: str | Path) -> tuple[list[LogEvent], int]:
    """Return (valid events sorted by time, number of rejected rows)."""
    path = Path(path)
    events: list[LogEvent] = []
    rejected = 0
    for raw in _iter_raw(path):
        clean = {k: _sanitize(v) for k, v in raw.items()}
        try:
            events.append(LogEvent.model_validate(clean))
        except ValidationError:
            rejected += 1
    events.sort(key=lambda e: e.timestamp)
    return events, rejected
