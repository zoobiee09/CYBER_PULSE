"""FastAPI backend for the React website.

Endpoints
  GET  /api/status                      LLM mode, privacy flag, scenarios
  POST /api/upload                      upload a CSV/JSON/JSONL log file -> a replay source id
  GET  /api/replay?source=..&speed=..   Server-Sent Events: events stream in, detection runs live,
                                        then the agents investigate (stops at the approval gate)
  POST /api/runs/{run_id}/decision      analyst approves / rejects -> Antibody agent runs
  GET  /api/sandbox, POST /api/sandbox/reset
Everything else serves the built React app from web/dist.
"""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from langgraph.types import Command
from pydantic import BaseModel

from cyberpulse.agents.telemetry import _profile
from cyberpulse.config import ROOT_DIR, SETTINGS
from cyberpulse.core.baseline import detect_anomalies
from cyberpulse.core.parser import load_events
from cyberpulse.graph import build_graph
from cyberpulse.state import Anomaly

WEB_DIST = ROOT_DIR / "web" / "dist"
UPLOAD_DIR = SETTINGS.sandbox_dir / "uploads"
MAX_UPLOAD_BYTES = 5 * 1024 * 1024

SCENARIOS: dict[str, dict[str, str]] = {
    "bruteforce": {"title": "Password attack on a server",
                   "summary": "An outside attacker guesses SSH passwords, gets in and downloads a tool.",
                   "file": "scenario_bruteforce.jsonl"},
    "exfil": {"title": "Data theft at 2 a.m.",
              "summary": "A finance laptop copies 2 GB of shared files to an unknown server overnight.",
              "file": "scenario_exfil.jsonl"},
    "iot": {"title": "Hacked lobby camera",
            "summary": "A camera is taken over with its factory password and joins a botnet.",
            "file": "scenario_iot.jsonl"},
    "clean": {"title": "Normal working day",
              "summary": "Ordinary logins and traffic. Nothing should be flagged.",
              "file": "scenario_clean.csv"},
}

# Replay pacing: 10 real minutes play as 1 second, bursts no faster than 25 events/s,
# quiet stretches capped, and the whole replay kept under ~45 s at 1x.
REAL_SECONDS_PER_SECOND = 240.0
MIN_GAP, MAX_GAP, MAX_TOTAL = 0.07, 0.35, 45.0
AGENT_PACE = 0.7          # pause between agent steps so the audience can follow them

UPLOADS: dict[str, dict[str, Any]] = {}
RUNS: dict[str, dict[str, Any]] = {}

app = FastAPI(title="CyberPulse", version="1.0")


# ----------------------------------------------------------------------------- helpers
def jsonable(x: Any) -> Any:
    if isinstance(x, BaseModel):
        return x.model_dump(mode="json")
    if isinstance(x, dict):
        return {k: jsonable(v) for k, v in x.items()}
    if isinstance(x, (list, tuple)):
        return [jsonable(v) for v in x]
    if isinstance(x, datetime):
        return x.isoformat()
    return x


def sse(kind: str, payload: dict[str, Any] | None = None) -> str:
    return f"data: {json.dumps({'type': kind, **(payload or {})})}\n\n"


def resolve_source(source: str) -> tuple[Path, str]:
    if source in SCENARIOS:
        return SETTINGS.logs_dir / SCENARIOS[source]["file"], SCENARIOS[source]["title"]
    if source.startswith("upload:") and source in UPLOADS:
        return UPLOADS[source]["path"], UPLOADS[source]["name"]
    raise HTTPException(404, f"Unknown source '{source}'. Pick a scenario or upload a log file.")


def anomaly_key(a: Anomaly) -> str:
    return f"{a.kind}|{a.entity}|{a.host}"


def metrics_for(events: list) -> dict[str, Any]:
    return {
        "events": len(events),
        "auth_failures": sum(1 for e in events if e.source == "auth" and e.status == "failure"),
        "mb_out": round(sum(e.bytes_out or 0 for e in events) / 1024**2, 1),
        "hosts": len({e.host for e in events}),
    }


def delays_for(events: list, speed: float) -> list[float]:
    gaps = [0.0] + [(b.timestamp - a.timestamp).total_seconds() for a, b in zip(events, events[1:])]
    d = [min(max(g / REAL_SECONDS_PER_SECOND, MIN_GAP), MAX_GAP) for g in gaps]
    total = sum(d)
    scale = min(1.0, MAX_TOTAL / total) if total else 1.0
    return [x * scale / max(speed, 0.1) for x in d]


def strip_state(delta: dict[str, Any]) -> dict[str, Any]:
    """Node updates for the browser: drop the raw event list (the browser already has it)."""
    return {k: jsonable(v) for k, v in (delta or {}).items() if k != "events"}


def agent_updates(stream: Iterator[dict], run_id: str) -> Iterator[tuple[str, dict[str, Any]]]:
    for update in stream:
        for node, delta in update.items():
            if node == "__interrupt__":
                payload = delta[0].value if delta else {}
                yield "approval_required", {"run_id": run_id, **jsonable(payload)}
            else:
                yield "agent", {"node": node, "update": strip_state(delta)}


# ----------------------------------------------------------------------------- endpoints
@app.get("/api/status")
def status() -> dict[str, Any]:
    return {
        "llm": SETTINGS.llm_label, "provider": SETTINGS.provider, "pii_redaction": SETTINGS.redact_pii,
        "dry_run": SETTINGS.dry_run,
        "scenarios": [{"id": k, "title": v["title"], "summary": v["summary"]} for k, v in SCENARIOS.items()],
    }


@app.post("/api/upload")
async def upload(file: UploadFile = File(...)) -> dict[str, Any]:
    name = Path(file.filename or "upload").name
    suffix = Path(name).suffix.lower()
    if suffix not in {".csv", ".json", ".jsonl"}:
        raise HTTPException(400, "Upload a .csv, .json or .jsonl log file.")
    data = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(413, "That file is over 5 MB. Upload a smaller slice of the logs.")
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    uid = uuid.uuid4().hex[:10]
    path = UPLOAD_DIR / f"{uid}{suffix}"
    path.write_bytes(data)
    try:
        events, rejected = load_events(path)
    except Exception as exc:  # unreadable JSON etc.
        path.unlink(missing_ok=True)
        raise HTTPException(400, f"Could not read that file: {exc}") from exc
    if not events:
        path.unlink(missing_ok=True)
        raise HTTPException(400, f"No usable events found ({rejected} rows rejected). Check the column names "
                                 "match the CyberPulse log format in the README.")
    source = f"upload:{uid}"
    UPLOADS[source] = {"path": path, "name": name}
    return {"source": source, "name": name, "events": len(events), "rejected": rejected,
            "from": events[0].timestamp.isoformat(), "to": events[-1].timestamp.isoformat()}


@app.get("/api/replay")
def replay(source: str, speed: float = 1.0) -> StreamingResponse:
    path, title = resolve_source(source)

    def stream() -> Iterator[str]:
        events, rejected = load_events(path)
        profile = _profile(str(SETTINGS.baseline_file))
        run_id = uuid.uuid4().hex[:12]
        yield sse("start", {"run_id": run_id, "source": source, "title": title, "total": len(events),
                            "rejected": rejected, "llm": SETTINGS.llm_label,
                            "from": events[0].timestamp.isoformat() if events else None,
                            "to": events[-1].timestamp.isoformat() if events else None})
        if not events:
            yield sse("final", {"run_id": run_id, "state": {"verdict": "NO TELEMETRY: the file has no usable events"}})
            return

        seen: dict[str, str] = {}
        every = max(1, len(events) // 300)       # detection cadence for big uploads
        for i, (event, delay) in enumerate(zip(events, delays_for(events, speed))):
            time.sleep(delay)
            yield sse("event", {"i": i, "event": event.model_dump(mode="json", exclude_none=True)})
            if i % every == 0 or i == len(events) - 1:
                anomalies, _ = detect_anomalies(events[: i + 1], profile)
                current = {anomaly_key(a) for a in anomalies}
                for gone in [k for k in seen if k not in current]:   # absorbed into a stronger finding
                    del seen[gone]
                    yield sse("anomaly_gone", {"key": gone})
                for a in anomalies:
                    key, desc = anomaly_key(a), a.description
                    if seen.get(key) != desc:
                        yield sse("anomaly", {"key": key, "new": key not in seen, "anomaly": jsonable(a)})
                        seen[key] = desc
                yield sse("metrics", {**metrics_for(events[: i + 1]), "anomalies": len(seen)})

        yield sse("window_closed", {"anomalies": len(seen)})
        graph = build_graph()
        config = {"configurable": {"thread_id": run_id}}
        RUNS[run_id] = {"graph": graph, "config": config}
        waiting = False
        for kind, payload in agent_updates(graph.stream({"log_path": str(path), "audit_log": []}, config,
                                                        stream_mode="updates"), run_id):
            time.sleep(AGENT_PACE)
            waiting = waiting or kind == "approval_required"
            yield sse(kind, payload)
        if not waiting:
            yield sse("final", {"run_id": run_id, "state": strip_state(graph.get_state(config).values)})

    return StreamingResponse(stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


class Decision(BaseModel):
    approved: bool


@app.post("/api/runs/{run_id}/decision")
def decide(run_id: str, decision: Decision) -> dict[str, Any]:
    run = RUNS.get(run_id)
    if run is None:
        raise HTTPException(404, "That investigation has expired. Start the replay again.")
    graph, config = run["graph"], run["config"]
    updates = [{"type": k, **p} for k, p in agent_updates(
        graph.stream(Command(resume={"approved": decision.approved}), config, stream_mode="updates"), run_id)]
    return {"updates": updates, "state": strip_state(graph.get_state(config).values)}


@app.get("/api/sandbox")
def sandbox() -> dict[str, Any]:
    f = SETTINGS.sandbox_dir / "enforcement_state.json"
    return json.loads(f.read_text(encoding="utf-8")) if f.exists() else {}


@app.post("/api/sandbox/reset")
def sandbox_reset() -> dict[str, str]:
    for name in ("enforcement_state.json", "actions.log"):
        (SETTINGS.sandbox_dir / name).unlink(missing_ok=True)
    return {"status": "cleared"}


# ----------------------------------------------------------------------------- React app
@app.get("/{path:path}", include_in_schema=False)
def spa(path: str):
    if not WEB_DIST.exists():
        return JSONResponse({"error": "The website is not built. Run: cd web && npm install && npm run build"},
                            status_code=503)
    target = (WEB_DIST / path).resolve()
    if path and target.is_file() and WEB_DIST.resolve() in target.parents:
        return FileResponse(target)
    return FileResponse(WEB_DIST / "index.html")
