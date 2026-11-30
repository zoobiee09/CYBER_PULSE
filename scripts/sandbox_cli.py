"""Simulated enforcement point (stand-in for iptables / EDR API / IdP API).

The Antibody Executor calls this via `subprocess` exactly as it would call a real CLI, but it
only mutates ./sandbox/enforcement_state.json. Swap the body of `apply()` for real calls
(e.g. `iptables -A INPUT -s <ip> -j DROP`, CrowdStrike/Defender isolate API, Entra ID disable)
once you have a lab environment.

Usage: python scripts/sandbox_cli.py <action> <target> [--host HOST] [--reason TEXT]
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

SANDBOX = Path(__file__).resolve().parent.parent / "sandbox"
STATE = SANDBOX / "enforcement_state.json"
ACTIONS = {
    "block_ip": "blocked_ips",
    "isolate_host": "isolated_hosts",
    "kill_process": "killed_processes",
    "disable_user": "disabled_users",
    "revoke_token": "revoked_tokens",
    "add_watchlist": "watchlist",
}


def load() -> dict[str, list]:
    if STATE.exists():
        return json.loads(STATE.read_text(encoding="utf-8"))
    return {v: [] for v in ACTIONS.values()}


def apply(action: str, target: str, host: str | None, reason: str) -> str:
    state = load()
    bucket = state.setdefault(ACTIONS[action], [])
    key = f"{host}:{target}" if action == "kill_process" and host else target
    if any(item.get("target") == key for item in bucket):
        return f"NOOP {action} {key} (already enforced)"
    bucket.append({"target": key, "reason": reason, "at": datetime.now(timezone.utc).isoformat(timespec="seconds")})
    SANDBOX.mkdir(exist_ok=True)
    STATE.write_text(json.dumps(state, indent=2), encoding="utf-8")
    with (SANDBOX / "actions.log").open("a", encoding="utf-8") as f:
        f.write(f"{datetime.now(timezone.utc).isoformat(timespec='seconds')} {action} {key} :: {reason}\n")
    return f"OK {action} {key}"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=sorted(ACTIONS))
    ap.add_argument("target")
    ap.add_argument("--host")
    ap.add_argument("--reason", default="")
    a = ap.parse_args()
    print(apply(a.action, a.target, a.host, a.reason))
    return 0


if __name__ == "__main__":
    sys.exit(main())
