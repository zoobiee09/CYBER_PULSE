"""Central configuration. Every knob is overridable via environment variables (.env)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

ROOT_DIR: Path = Path(__file__).resolve().parent.parent

try:  # optional dependency
    from dotenv import load_dotenv

    load_dotenv(ROOT_DIR / ".env")
except ImportError:  # pragma: no cover
    pass


def _env_bool(name: str, default: bool) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    # --- LLM ---------------------------------------------------------------
    anthropic_api_key: str | None = field(default_factory=lambda: os.getenv("ANTHROPIC_API_KEY"))
    # Reasoning-heavy agents (Threat Intel, IR Executive) use the stronger model;
    # the high-volume / cheap path uses the fast model.
    reasoning_model: str = field(default_factory=lambda: os.getenv("CP_REASONING_MODEL", "claude-sonnet-5-5"))
    fast_model: str = field(default_factory=lambda: os.getenv("CP_FAST_MODEL", "claude-haiku-5-5"))
    temperature: float = 0.0
    max_tool_iterations: int = 6

    # --- Paths -------------------------------------------------------------
    logs_dir: Path = ROOT_DIR / "logs"
    data_dir: Path = ROOT_DIR / "data"
    sandbox_dir: Path = ROOT_DIR / "sandbox"
    baseline_file: Path = ROOT_DIR / "logs" / "baseline_normal.jsonl"

    # --- Detection thresholds ---------------------------------------------
    window_minutes: int = 5
    failed_login_threshold: int = 8          # absolute floor per src_ip per window
    zscore_threshold: float = 3.0            # statistical deviation from baseline
    exfil_bytes_floor: int = 200 * 1024**2   # 200 MB minimum to even consider exfil

    # --- Response guardrails ----------------------------------------------
    dry_run: bool = field(default_factory=lambda: _env_bool("CP_DRY_RUN", False))
    # Darktrace-style "surgical" response: low-blast-radius actions run autonomously,
    # business-disruptive ones wait for a human. Enforced in code, not by the LLM.
    disruptive_actions: frozenset[str] = frozenset({"isolate_host", "disable_user", "revoke_token"})
    # Assets the Antibody agent must NEVER block/isolate, whatever the LLM says.
    protected_ips: frozenset[str] = frozenset({"10.0.0.1", "10.0.0.2", "10.0.0.53"})   # gateway, DC, DNS
    protected_hosts: frozenset[str] = frozenset({"DC01", "FW-CORE"})

    @property
    def llm_enabled(self) -> bool:
        return bool(self.anthropic_api_key) and not _env_bool("CP_OFFLINE", False)


SETTINGS = Settings()

SEVERITY_ORDER: dict[str, int] = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
