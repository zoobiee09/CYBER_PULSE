"""Containment ("antibody") tools.

Every tool goes through `_enforce()`, which applies hard guardrails in code — the LLM can
propose anything, but it cannot bypass these checks:
  * action must be in the allowlist (ActionType)
  * protected IPs/hosts (gateway, DC, DNS, core firewall) are never touched
  * IP targets must be valid addresses; internal ranges can't be firewall-blocked
  * commands are argv lists (no shell=True), with a timeout
  * CP_DRY_RUN=true turns every action into a logged no-op
"""
from __future__ import annotations

import ipaddress
import subprocess
import sys

from langchain_core.tools import tool

from cyberpulse.config import ROOT_DIR, SETTINGS
from cyberpulse.state import ActionResult, ActionType

SANDBOX_CLI = ROOT_DIR / "scripts" / "sandbox_cli.py"


def _guardrail(action: ActionType, target: str, host: str | None) -> str | None:
    """Return a rejection reason, or None if the action is allowed."""
    if not target or len(target) > 128:
        return "empty or oversized target"
    if target in SETTINGS.protected_ips or target in SETTINGS.protected_hosts or host in SETTINGS.protected_hosts:
        return f"{target} is a protected critical asset"
    if action == "block_ip":
        try:
            ip = ipaddress.ip_address(target)
        except ValueError:
            return f"'{target}' is not a valid IP address"
        if ip.is_private or ip.is_loopback:
            return "refusing to firewall-block an internal address; isolate the host instead"
    if action == "kill_process" and not target.isdigit():
        return "kill_process target must be a numeric pid"
    return None


def _enforce(step: int, action: ActionType, target: str, reason: str, host: str | None = None) -> ActionResult:
    if (why := _guardrail(action, target, host)) is not None:
        return ActionResult(step=step, action=action, target=target, status="blocked_by_guardrail", detail=why)
    if SETTINGS.dry_run:
        return ActionResult(step=step, action=action, target=target, status="dry_run",
                            detail=f"would run: sandbox_cli {action} {target}")
    argv = [sys.executable, str(SANDBOX_CLI), action, target, "--reason", reason[:200]]
    if host:
        argv += ["--host", host]
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=10, check=False)
    except subprocess.TimeoutExpired:
        return ActionResult(step=step, action=action, target=target, status="failed", detail="timeout")
    ok = proc.returncode == 0
    return ActionResult(step=step, action=action, target=target, status="executed" if ok else "failed",
                        detail=(proc.stdout or proc.stderr).strip())


# --- LangChain tool wrappers (bound to the Antibody Executor LLM) --------------------------
@tool
def simulate_firewall_block(ip: str, reason: str, step: int = 0) -> str:
    """Block all traffic to/from an EXTERNAL IP address at the perimeter firewall."""
    return _enforce(step, "block_ip", ip, reason).model_dump_json()


@tool
def isolate_host(hostname: str, reason: str, step: int = 0) -> str:
    """Network-isolate a host (EDR containment) so it can only reach the security console."""
    return _enforce(step, "isolate_host", hostname, reason).model_dump_json()


@tool
def terminate_process(pid: str, hostname: str, reason: str, step: int = 0) -> str:
    """Kill a running process by pid on a given host."""
    return _enforce(step, "kill_process", pid, reason, host=hostname).model_dump_json()


@tool
def disable_user_account(username: str, reason: str, step: int = 0) -> str:
    """Disable a user account in the identity provider and end its active sessions."""
    return _enforce(step, "disable_user", username, reason).model_dump_json()


@tool
def revoke_api_token(token_id: str, reason: str, step: int = 0) -> str:
    """Revoke an API token / session token."""
    return _enforce(step, "revoke_token", token_id, reason).model_dump_json()


@tool
def add_to_watchlist(entity: str, reason: str, step: int = 0) -> str:
    """Put an IP/user/host on the heightened-monitoring watchlist (non-disruptive)."""
    return _enforce(step, "add_watchlist", entity, reason).model_dump_json()


RESPONSE_TOOLS = [simulate_firewall_block, isolate_host, terminate_process,
                  disable_user_account, revoke_api_token, add_to_watchlist]
