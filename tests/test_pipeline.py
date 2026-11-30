"""End-to-end tests. Run: pytest -q"""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from langchain_core.messages import AIMessage

import cyberpulse.core.llm as llm_mod
from cyberpulse.config import ROOT_DIR, SETTINGS
from cyberpulse.state import ThreatReport
from cyberpulse.tools.response_tools import _enforce
from main import SCENARIOS, run_pipeline


@pytest.fixture(autouse=True)
def clean_sandbox():
    for f in ("enforcement_state.json", "actions.log"):
        (SETTINGS.sandbox_dir / f).unlink(missing_ok=True)
    yield


def test_clean_logs_short_circuit():
    s = run_pipeline(SCENARIOS["clean"], approve=None)
    assert s["verdict"].startswith("ALL CLEAR")
    assert s["threat_report"] is None and s["action_results"] == []


def test_empty_file(tmp_path: Path):
    p = tmp_path / "empty.jsonl"
    p.write_text("")
    assert run_pipeline(p, approve=None)["verdict"].startswith("NO TELEMETRY")


def test_missing_file(tmp_path: Path):
    assert run_pipeline(tmp_path / "nope.jsonl", approve=None)["verdict"].startswith("ERROR")


def test_malformed_rows_are_rejected_not_fatal(tmp_path: Path):
    p = tmp_path / "bad.jsonl"
    p.write_text('{"timestamp": "not-a-date", "source": "auth"}\n{broken json\n')
    s = run_pipeline(p, approve=None)
    assert s["metrics"]["rejected_rows"] == 1 and s["verdict"].startswith("NO TELEMETRY")


def test_bruteforce_contained():
    s = run_pipeline(SCENARIOS["bruteforce"], approve=True)
    assert s["threat_report"].severity == "critical"
    assert any(t.technique_id.startswith("T1110") for t in s["threat_report"].techniques)
    targets = {(a.action, a.target) for a in s["action_results"] if a.status == "executed"}
    assert ("block_ip", "185.220.101.47") in targets
    state = json.loads((SETTINGS.sandbox_dir / "enforcement_state.json").read_text())
    assert state["blocked_ips"][0]["target"] == "185.220.101.47"


def test_rejection_runs_only_safe_actions():
    s = run_pipeline(SCENARIOS["exfil"], approve=False)
    status = {a.action: a.status for a in s["action_results"]}
    assert status["isolate_host"] == "skipped"
    assert status["block_ip"] == "executed" and status["kill_process"] == "executed"


@pytest.mark.parametrize("action,target", [
    ("block_ip", "10.0.0.1"),      # protected gateway
    ("block_ip", "10.0.1.13"),     # internal address
    ("block_ip", "not-an-ip"),
    ("isolate_host", "DC01"),      # protected domain controller
    ("kill_process", "rm -rf /"),  # non-numeric pid
])
def test_guardrails(action, target):
    assert _enforce(1, action, target, "test").status == "blocked_by_guardrail"


# ----------------------------------------------------------------------------- LLM path (stubbed)
class StubClaude:
    """Mimics ChatAnthropic.bind_tools().invoke(): first asks for a tool, then answers."""

    def __init__(self) -> None:
        self.calls = 0

    def bind_tools(self, tools, tool_choice=None):
        self.tool_choice = tool_choice
        return self

    def invoke(self, messages):
        self.calls += 1
        if self.tool_choice == "ThreatReport":
            report = ThreatReport(is_threat=True, severity="critical", confidence=0.93, title="SSH brute force -> compromise",
                                  narrative="stub", kill_chain_stage="Initial Access", affected_entities=["185.220.101.47"])
            return AIMessage(content="", tool_calls=[{"name": "ThreatReport", "args": report.model_dump(), "id": "f1"}])
        if self.calls == 1:
            return AIMessage(content="", tool_calls=[{"name": "lookup_ip_reputation",
                                                      "args": {"ip": "185.220.101.47"}, "id": "t1"}])
        return AIMessage(content="done")


def test_llm_tool_loop(monkeypatch):
    from cyberpulse.agents.threat_intel import INTEL_TOOLS, SYSTEM_PROMPT

    monkeypatch.setattr(llm_mod, "get_llm", lambda kind="reasoning": StubClaude())
    report, trace = llm_mod.run_agent(system=SYSTEM_PROMPT, task="x", schema=ThreatReport, tools=INTEL_TOOLS)
    assert report.severity == "critical"
    assert trace == ['tool lookup_ip_reputation({"ip": "185.220.101.47"})']


# ----------------------------------------------------------------------------- IoT + privacy
def test_iot_botnet_detected_and_contained():
    s = run_pipeline(SCENARIOS["iot"], approve=True)
    kinds = {a.kind for a in s["anomalies"]}
    assert {"beaconing", "internal_scan", "success_after_failures"} <= kinds
    ids = {t.technique_id for t in s["threat_report"].techniques}
    assert {"T1071", "T1046"} <= ids
    blocked = {a.target for a in s["action_results"] if a.action == "block_ip" and a.status == "executed"}
    assert {"103.145.13.88", "91.92.248.17"} <= blocked


def test_llm_never_sees_internal_identities():
    s = run_pipeline(SCENARIOS["exfil"], approve=False)
    preview = s["llm_preview"]
    for secret in ("bob", "WS-03", "10.0.1.13"):
        assert secret not in preview
    assert "45.77.12.9" in preview          # external IOC kept for threat intel
    assert s["privacy_stats"]["HOST"] > 0


def test_redactor_round_trip():
    from cyberpulse.core.privacy import Redactor
    from cyberpulse.state import LogEvent
    ev = LogEvent(timestamp="2026-11-08T10:00:00", source="auth", host="WS-03", event="windows_logon",
                  user="bob", src_ip="10.0.1.13", status="success")
    r = Redactor().learn([ev])
    text = "bob on WS-03 (10.0.1.13) talked to 45.77.12.9"
    red = r.redact(text)
    assert "bob" not in red and "WS-03" not in red and "45.77.12.9" in red
    assert r.restore(red) == text
    assert r.restore_obj({"target": red.split()[2]}) == {"target": "WS-03"}


# ----------------------------------------------------------------------------- website API
def _sse(client, source):
    import cyberpulse.api as api
    api.REAL_SECONDS_PER_SECOND, api.MIN_GAP, api.MAX_GAP, api.AGENT_PACE = 1e9, 0, 0, 0
    msgs = []
    with client.stream("GET", "/api/replay", params={"source": source}) as r:
        for line in r.iter_lines():
            if line.startswith("data: "):
                msgs.append(json.loads(line[6:]))
    return msgs


def test_api_replay_approval_and_upload():
    from fastapi.testclient import TestClient
    import cyberpulse.api as api
    c = TestClient(api.app)
    msgs = _sse(c, "iot")
    kinds = [m["type"] for m in msgs]
    assert kinds[0] == "start" and "anomaly" in kinds and kinds[-1] == "approval_required"
    run_id = msgs[-1]["run_id"]
    out = c.post(f"/api/runs/{run_id}/decision", json={"approved": True}).json()
    assert out["state"]["verdict"].startswith("THREAT STOPPED")
    clean = _sse(c, "clean")
    assert clean[-1]["type"] == "final" and clean[-1]["state"]["verdict"].startswith("ALL CLEAR")
    up = c.post("/api/upload", files={"file": ("x.jsonl", (ROOT_DIR / "logs" / "scenario_exfil.jsonl").read_bytes())})
    assert up.status_code == 200 and up.json()["events"] > 0
    assert c.post("/api/upload", files={"file": ("x.txt", b"hi")}).status_code == 400
    assert c.post("/api/runs/nope/decision", json={"approved": True}).status_code == 404
