"""Typed contracts shared by every agent: log events, findings, reports and the graph state."""
from __future__ import annotations

import operator
from datetime import datetime
from typing import Annotated, Literal, TypedDict

from pydantic import BaseModel, Field

Severity = Literal["none", "low", "medium", "high", "critical"]
ActionType = Literal["block_ip", "isolate_host", "kill_process", "disable_user", "revoke_token", "add_watchlist"]


# ----------------------------------------------------------------------------- telemetry
class LogEvent(BaseModel):
    """Normalized event — every source (auth / network / sysmon) is mapped into this schema."""

    timestamp: datetime
    source: Literal["auth", "network", "sysmon"]
    host: str
    event: str                                   # e.g. ssh_login, flow, process_create
    user: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    status: str | None = None                    # success / failure
    bytes_out: int | None = None
    process: str | None = None
    pid: int | None = None
    command_line: str | None = None


class Anomaly(BaseModel):
    """A statistical / rule deviation from the learned baseline (no LLM involved)."""

    anomaly_id: str
    kind: str                                    # failed_login_spike, unknown_ip, exfil_volume ...
    description: str
    entity: str                                  # ip / user / host the deviation is about
    host: str | None = None
    first_seen: datetime
    last_seen: datetime
    score: float = Field(ge=0, le=1, description="0..1 confidence of the deviation")
    evidence: dict = Field(default_factory=dict)


# ----------------------------------------------------------------------------- intel
class TechniqueMatch(BaseModel):
    technique_id: str = Field(description="MITRE ATT&CK id, e.g. T1110.001")
    name: str
    tactic: str
    rationale: str


class ThreatReport(BaseModel):
    is_threat: bool
    severity: Severity
    confidence: float = Field(ge=0, le=1)
    title: str
    narrative: str = Field(description="Correlated, time-ordered story of the incident")
    kill_chain_stage: str
    techniques: list[TechniqueMatch] = Field(default_factory=list)
    affected_entities: list[str] = Field(default_factory=list)
    false_positive_notes: str = ""


# ----------------------------------------------------------------------------- response
class MitigationStep(BaseModel):
    step: int
    action: ActionType
    target: str = Field(description="IP, hostname, username, pid or token id")
    reason: str
    host: str | None = Field(default=None, description="Host the action applies to (for kill_process)")
    reversible: bool = True


class ResponsePlan(BaseModel):
    summary: str
    steps: list[MitigationStep]
    requires_human_approval: bool
    rollback_notes: str = ""


class ActionResult(BaseModel):
    step: int
    action: ActionType
    target: str
    status: Literal["executed", "dry_run", "blocked_by_guardrail", "failed", "skipped"]
    detail: str


# ----------------------------------------------------------------------------- graph state
class SOCState(TypedDict, total=False):
    log_path: str
    events: list[LogEvent]
    metrics: dict
    anomalies: list[Anomaly]
    threat_report: ThreatReport | None
    response_plan: ResponsePlan | None
    approved: bool | None
    action_results: list[ActionResult]
    verdict: str                                  # final one-line outcome for the dashboard
    llm_preview: str                              # exactly what the LLM is shown (pseudonymised)
    privacy_stats: dict                           # identifiers pseudonymised, by kind
    # append-only audit trail; each agent adds its own lines
    audit_log: Annotated[list[str], operator.add]
