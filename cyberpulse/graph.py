"""LangGraph orchestration.

    telemetry ──(no anomalies / error)──────────────────────────────► close_clean ─► END
        │
        ▼
    threat_intel ──(not a threat, or severity low)──────────────────► close_benign ─► END
        │
        ▼
    ir_executive ─► human_approval (interrupt only if plan has disruptive actions)
                          │
                          ▼
                     antibody_executor ─► END
"""
from __future__ import annotations

from typing import Literal

from langgraph.checkpoint.memory import MemorySaver
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt

from cyberpulse.agents.antibody import antibody_executor_agent
from cyberpulse.agents.ir_executive import ir_executive_agent
from cyberpulse.agents.telemetry import telemetry_agent
from cyberpulse.agents.threat_intel import threat_intel_agent
from cyberpulse.config import SEVERITY_ORDER
from cyberpulse.state import SOCState


# ----------------------------------------------------------------------------- routers
def route_after_telemetry(state: SOCState) -> Literal["threat_intel", "close_clean"]:
    if state.get("metrics", {}).get("error") or not state.get("anomalies"):
        return "close_clean"
    return "threat_intel"


def route_after_intel(state: SOCState) -> Literal["ir_executive", "close_benign"]:
    report = state.get("threat_report")
    if report is None or not report.is_threat or SEVERITY_ORDER[report.severity] < SEVERITY_ORDER["medium"]:
        return "close_benign"
    return "ir_executive"


# ----------------------------------------------------------------------------- terminal nodes
def close_clean(state: SOCState) -> SOCState:
    if state.get("verdict", "").startswith("ERROR"):
        return {}
    n = state.get("metrics", {}).get("events_analyzed", 0)
    verdict = "NO TELEMETRY — empty batch" if n == 0 else f"ALL CLEAR — {n} events match the learned baseline"
    return {"verdict": verdict, "threat_report": None, "response_plan": None, "action_results": [],
            "audit_log": [f"[orchestrator] {verdict}; LLM agents not invoked (zero cost)"]}


def close_benign(state: SOCState) -> SOCState:
    r = state["threat_report"]
    verdict = f"MONITOR — anomalies judged {r.severity if r else 'benign'}; no action needed"
    return {"verdict": verdict, "response_plan": None, "action_results": [],
            "audit_log": [f"[orchestrator] {verdict}"]}


def human_approval(state: SOCState) -> SOCState:
    plan = state["response_plan"]
    if plan is None or not plan.requires_human_approval:
        return {"approved": True, "audit_log": ["[approval] auto-approved: no disruptive actions"]}
    if state.get("approved") is not None:  # pre-decided (e.g. --auto-approve / tests)
        return {"audit_log": [f"[approval] pre-set decision: approved={state['approved']}"]}
    decision = interrupt({
        "question": "Approve the actions that disrupt the business?",
        "steps": [s.model_dump() for s in plan.steps],
    })
    approved = bool(decision.get("approved")) if isinstance(decision, dict) else bool(decision)
    return {"approved": approved, "audit_log": [f"[approval] analyst decision: approved={approved}"]}


# ----------------------------------------------------------------------------- builder
def build_graph(checkpointer=None):
    g = StateGraph(SOCState)
    g.add_node("telemetry", telemetry_agent)
    g.add_node("threat_intel", threat_intel_agent)
    g.add_node("ir_executive", ir_executive_agent)
    g.add_node("human_approval", human_approval)
    g.add_node("antibody_executor", antibody_executor_agent)
    g.add_node("close_clean", close_clean)
    g.add_node("close_benign", close_benign)

    g.add_edge(START, "telemetry")
    g.add_conditional_edges("telemetry", route_after_telemetry)
    g.add_conditional_edges("threat_intel", route_after_intel)
    g.add_edge("ir_executive", "human_approval")
    g.add_edge("human_approval", "antibody_executor")
    g.add_edge("antibody_executor", END)
    g.add_edge("close_clean", END)
    g.add_edge("close_benign", END)
    return g.compile(checkpointer=checkpointer or MemorySaver(serde=_serde()))


def _serde() -> JsonPlusSerializer:
    """Allow-list our Pydantic state models for checkpoint (de)serialization."""
    models = ["LogEvent", "Anomaly", "TechniqueMatch", "ThreatReport", "MitigationStep", "ResponsePlan", "ActionResult"]
    return JsonPlusSerializer(allowed_msgpack_modules=[("cyberpulse.state", m) for m in models])
