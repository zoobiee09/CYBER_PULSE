"""CyberPulse SOC Control Room — Streamlit dashboard.

Run: streamlit run app.py
"""
from __future__ import annotations

import json
import tempfile
import uuid
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st
from langgraph.types import Command

from cyberpulse.config import SETTINGS
from cyberpulse.graph import build_graph
from main import SCENARIOS

st.set_page_config(page_title="CyberPulse SOC", page_icon="🛡️", layout="wide")
SEV_COLOR = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢", "none": "⚪"}

if "graph" not in st.session_state:
    st.session_state.graph = build_graph()
    st.session_state.result = None
    st.session_state.thread = None

# ----------------------------------------------------------------------------- sidebar
with st.sidebar:
    st.title("🛡️ CyberPulse")
    st.caption("Autonomous multi-agent threat detection & response")
    st.write("**LLM:**", SETTINGS.llm_label)
    st.write("**PII redaction:**", "🔒 on" if SETTINGS.redact_pii else "off")
    st.write("**Dry run:**", SETTINGS.dry_run)
    choice = st.radio("Telemetry source", [*SCENARIOS, "upload"], format_func=str.title)
    upload = st.file_uploader("CSV / JSON / JSONL", type=["csv", "json", "jsonl"]) if choice == "upload" else None
    if st.button("Reset sandbox enforcement"):
        for f in ("enforcement_state.json", "actions.log"):
            (SETTINGS.sandbox_dir / f).unlink(missing_ok=True)
        st.success("Sandbox cleared")
    run = st.button("▶ Run investigation", type="primary", width="stretch")


def timeline_chart(events: list, anomalies: list) -> None:
    """Events per minute around the incident, with anomaly markers."""
    if not events or not anomalies:
        return
    start = min(a.first_seen for a in anomalies) - pd.Timedelta(minutes=5)
    end = max(a.last_seen for a in anomalies) + pd.Timedelta(minutes=5)

    def category(e) -> str:
        if e.source == "auth":
            return "login failed" if e.status == "failure" else "login success"
        return "process" if e.source == "sysmon" else "network flow"

    rows = [{"minute": e.timestamp.strftime("%H:%M"), "type": category(e)}
            for e in events if start <= e.timestamp <= end]
    if not rows:
        return
    df = pd.DataFrame(rows).groupby(["minute", "type"]).size().reset_index(name="events")
    short = {"failed_login_spike": "brute force", "success_after_failures": "breach", "beaconing": "C2 beacon",
             "internal_scan": "scan", "exfil_volume": "exfil", "suspicious_process": "bad process",
             "non_standard_port": "odd port", "off_hours_activity": "off-hours", "unknown_source_ip": "new IP"}
    per_min: dict[str, list[str]] = {}
    for a in sorted(anomalies, key=lambda a: a.first_seen):
        per_min.setdefault(a.first_seen.strftime("%H:%M"), []).append(short.get(a.kind, a.kind))
    marks = pd.DataFrame([{"minute": m, "anomaly": " + ".join(dict.fromkeys(k)), "row": i % 2}
                          for i, (m, k) in enumerate(per_min.items())])
    order = sorted(set(pd.DataFrame(rows)["minute"]) | set(marks["minute"]))
    colors = alt.Scale(domain=["login failed", "login success", "network flow", "process"],
                       range=["#d1495b", "#edae49", "#00798c", "#30638e"])
    bars = alt.Chart(df).mark_bar().encode(
        x=alt.X("minute:O", title=None, sort=order, axis=alt.Axis(labelAngle=0)),
        y=alt.Y("events:Q", title="events / min"),
        color=alt.Color("type:N", scale=colors, legend=alt.Legend(orient="top", title=None)),
        tooltip=["minute:O", "type:N", "events:Q"])
    labels = alt.Chart(marks).mark_text(angle=0, fontSize=11, fontWeight="bold", color="#b4232c", align="left",
                                        dx=4).encode(
        x=alt.X("minute:O", sort=order), y=alt.Y("row:O", axis=None, scale=alt.Scale(range=[6, 20])),
        text="anomaly:N")
    rules = alt.Chart(marks).mark_rule(color="#b4232c", strokeDash=[4, 3], opacity=0.7).encode(
        x=alt.X("minute:O", sort=order), tooltip=["anomaly:N", "minute:O"])
    st.altair_chart((bars + rules + labels).properties(height=220, title="Attack timeline (dashed = anomaly detected)"),
                    width="stretch")


def _config() -> dict:
    return {"configurable": {"thread_id": st.session_state.thread}}


if run:
    if choice == "upload":
        if upload is None:
            st.warning("Upload a log file first.")
            st.stop()
        tmp = Path(tempfile.mkdtemp()) / upload.name
        tmp.write_bytes(upload.getvalue())
        path = tmp
    else:
        path = SCENARIOS[choice]
    st.session_state.thread = str(uuid.uuid4())
    with st.spinner("Agents investigating…"):
        st.session_state.result = st.session_state.graph.invoke({"log_path": str(path), "audit_log": []}, _config())

res = st.session_state.result
if res is None:
    st.info("Pick a telemetry source and run an investigation.")
    st.stop()

# ----------------------------------------------------------------------------- approval gate
if "__interrupt__" in res:
    payload = res["__interrupt__"][0].value
    st.error("⚠️ Your approval is needed before the bigger actions run")
    st.dataframe(pd.DataFrame(payload["steps"])[["step", "action", "target", "reason"]],
                 hide_index=True, width="stretch")
    c1, c2 = st.columns(2)
    decision = None
    if c1.button("✅ Approve all actions", type="primary", width="stretch"):
        decision = True
    if c2.button("✋ Reject (run safe actions only)", width="stretch"):
        decision = False
    if decision is not None:
        st.session_state.result = st.session_state.graph.invoke(Command(resume={"approved": decision}), _config())
        st.rerun()
    # show what we know so far
    res = st.session_state.graph.get_state(_config()).values

# ----------------------------------------------------------------------------- verdict + metrics
verdict = res.get("verdict", "Awaiting analyst decision…")
(st.success if verdict.startswith(("ALL CLEAR", "MONITOR")) else st.error if "STOPPED" in verdict else st.warning)(verdict)

m = res.get("metrics", {})
cols = st.columns([1, 1, 1, 1, 1.5])
cols[0].metric("Events", m.get("events_analyzed", 0))
cols[1].metric("Anomalies", m.get("anomaly_count", 0))
cols[2].metric("Auth failures", m.get("auth_failures", 0))
cols[3].metric("MB out", m.get("total_mb_out", 0))
report = res.get("threat_report")
cols[4].metric("Severity", f"{SEV_COLOR[report.severity]} {report.severity.upper()}" if report else "—")

tab_inc, tab_anom, tab_resp, tab_priv, tab_audit = st.tabs(
    ["Incident", "Anomalies", "Response", "Privacy", "Agent audit trail"])

with tab_inc:
    if report:
        st.subheader(report.title)
        st.write(f"**Kill-chain stage:** {report.kill_chain_stage} · **Confidence:** {report.confidence:.0%}")
        timeline_chart(res.get("events", []), res.get("anomalies", []))
        for step in report.narrative.split(" -> "):
            st.markdown(f"- {step}")
        if report.techniques:
            st.dataframe(pd.DataFrame([t.model_dump() for t in report.techniques]), hide_index=True,
                         width="stretch")
        if report.false_positive_notes:
            st.caption(f"Analyst note: {report.false_positive_notes}")
    else:
        st.write("No incident opened.")

with tab_anom:
    anomalies = res.get("anomalies", [])
    if anomalies:
        st.dataframe(pd.DataFrame([{**a.model_dump(exclude={"evidence"}), "evidence": json.dumps(a.evidence)}
                                   for a in anomalies]), hide_index=True, width="stretch")
    else:
        st.write("Telemetry matches the learned baseline.")

with tab_resp:
    plan = res.get("response_plan")
    if plan:
        st.write(f"**Plan:** {plan.summary}")
        st.dataframe(pd.DataFrame([s.model_dump() for s in plan.steps]), hide_index=True, width="stretch")
    if res.get("action_results"):
        st.write("**Executed by Antibody agent**")
        st.dataframe(pd.DataFrame([a.model_dump() for a in res["action_results"]]), hide_index=True,
                     width="stretch")
    state_file = SETTINGS.sandbox_dir / "enforcement_state.json"
    if state_file.exists():
        with st.expander("Sandbox enforcement state"):
            st.json(json.loads(state_file.read_text()))

with tab_priv:
    stats = res.get("privacy_stats")
    if stats is None:
        st.write("No data left the system: clean telemetry never reaches an LLM.")
    else:
        st.write("Before any LLM call, personal and internal identifiers are replaced with pseudonyms. "
                 "External attacker IPs are kept so threat intel still works. The mapping never leaves this machine.")
        pc = st.columns(len(stats) or 1)
        for col, (kind, n) in zip(pc, sorted(stats.items())):
            col.metric(f"{kind} pseudonymised", n)
        st.write("**Exactly what the LLM receives:**")
        st.code(res.get("llm_preview", "")[:4000], language="json")

with tab_audit:
    st.code("\n".join(res.get("audit_log", [])), language="text")
