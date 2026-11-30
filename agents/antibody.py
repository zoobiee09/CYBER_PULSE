"""Agent 4 — Antibody Executor.

Translates each structured MitigationStep into a concrete tool call. This is intentionally a
deterministic dispatcher rather than a free-form LLM tool-caller: the plan is already
machine-readable, so re-asking a model to "pick a tool" would only add a chance of it executing
something that was never approved. The LLM decides WHAT; code decides HOW and IF.

If the human rejected (or never answered) the approval request, only the non-disruptive steps
run (block external IP, kill process, watchlist) — Darktrace-style partial autonomy.
"""
from __future__ import annotations

from cyberpulse.config import SETTINGS
from cyberpulse.state import ActionResult, MitigationStep, SOCState
from cyberpulse.tools.response_tools import _enforce


def execute_step(step: MitigationStep) -> ActionResult:
    return _enforce(step.step, step.action, step.target, step.reason, host=step.host)


def antibody_executor_agent(state: SOCState) -> SOCState:
    plan = state["response_plan"]
    assert plan is not None
    approved = bool(state.get("approved"))
    results: list[ActionResult] = []
    for step in plan.steps:
        if step.action in SETTINGS.disruptive_actions and not approved:
            results.append(ActionResult(step=step.step, action=step.action, target=step.target,
                                        status="skipped", detail="disruptive action not approved by analyst"))
            continue
        results.append(execute_step(step))

    executed = sum(r.status in {"executed", "dry_run"} for r in results)
    report = state["threat_report"]
    verdict = (f"THREAT CONTAINED — {report.severity.upper()}: {report.title} "
               f"({executed}/{len(results)} actions applied)")
    lines = [f"[antibody] step {r.step} {r.action} {r.target}: {r.status} ({r.detail})" for r in results]
    return {"action_results": results, "verdict": verdict, "audit_log": lines}
