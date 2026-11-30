"""CyberPulse — end-to-end CLI run of the autonomous SOC pipeline.

Examples
    python main.py --scenario bruteforce            # asks you before disruptive actions
    python main.py --scenario exfil --auto-approve
    python main.py --scenario clean                 # all-clear route, no LLM calls
    python main.py --log path/to/your_logs.jsonl
    python main.py --scenario iot --auto-approve     # hacked IP camera (botnet)
    CP_OFFLINE=true python main.py --scenario exfil # force rule-based agents (no API key)
"""
from __future__ import annotations

import argparse
import json
import logging
import uuid
from pathlib import Path

from langgraph.types import Command

from cyberpulse.config import ROOT_DIR, SETTINGS
from cyberpulse.graph import build_graph
from cyberpulse.state import SOCState

SCENARIOS: dict[str, Path] = {
    "bruteforce": ROOT_DIR / "logs" / "scenario_bruteforce.jsonl",
    "exfil": ROOT_DIR / "logs" / "scenario_exfil.jsonl",
    "iot": ROOT_DIR / "logs" / "scenario_iot.jsonl",
    "clean": ROOT_DIR / "logs" / "scenario_clean.csv",
}


def run_pipeline(log_path: Path, approve: bool | None, thread_id: str | None = None) -> SOCState:
    """Run the graph. approve=None -> ask interactively when an interrupt fires."""
    graph = build_graph()
    config = {"configurable": {"thread_id": thread_id or str(uuid.uuid4())}}
    initial: SOCState = {"log_path": str(log_path), "audit_log": []}
    if approve is not None:
        initial["approved"] = approve

    result = graph.invoke(initial, config)
    while "__interrupt__" in result:
        payload = result["__interrupt__"][0].value
        print("\n⚠  HUMAN APPROVAL REQUIRED")
        for s in payload["steps"]:
            print(f"   {s['step']}. {s['action']:<14} {s['target']:<18} {s['reason']}")
        answer = input("Approve disruptive actions? [y/N]: ").strip().lower()
        result = graph.invoke(Command(resume={"approved": answer in {"y", "yes"}}), config)
    return result


def print_report(state: SOCState) -> None:
    bar = "═" * 78
    print(f"\n{bar}\n CYBERPULSE INCIDENT REPORT\n{bar}")
    print(" LLM:", SETTINGS.llm_label, "| PII redaction:", "on" if SETTINGS.redact_pii else "off")
    print(" Metrics:", json.dumps(state.get("metrics", {})))
    print("\n AUDIT TRAIL")
    for line in state.get("audit_log", []):
        print("  ", line)
    if (r := state.get("threat_report")):
        print(f"\n THREAT: {r.title}  [{r.severity.upper()}, confidence {r.confidence}]")
        print("  ", r.narrative)
        for t in r.techniques:
            print(f"   - {t.technique_id} {t.name} ({t.tactic})")
    if state.get("action_results"):
        print("\n ACTIONS")
        for a in state["action_results"]:
            print(f"   {a.step}. {a.action:<14} {a.target:<18} -> {a.status}")
    print(f"\n VERDICT: {state.get('verdict')}\n{bar}")


def main() -> None:
    ap = argparse.ArgumentParser(description="CyberPulse autonomous SOC")
    src = ap.add_mutually_exclusive_group()
    src.add_argument("--scenario", choices=sorted(SCENARIOS), default="bruteforce")
    src.add_argument("--log", type=Path, help="path to a CSV/JSON/JSONL log file")
    dec = ap.add_mutually_exclusive_group()
    dec.add_argument("--auto-approve", action="store_true", help="approve disruptive actions without asking")
    dec.add_argument("--reject", action="store_true", help="deny disruptive actions (only safe ones run)")
    ap.add_argument("--reset-sandbox", action="store_true", help="clear simulated enforcement state first")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING)

    if args.reset_sandbox:
        for f in ("enforcement_state.json", "actions.log"):
            (SETTINGS.sandbox_dir / f).unlink(missing_ok=True)

    approve = True if args.auto_approve else False if args.reject else None
    state = run_pipeline(args.log or SCENARIOS[args.scenario], approve)
    print_report(state)


if __name__ == "__main__":
    main()
