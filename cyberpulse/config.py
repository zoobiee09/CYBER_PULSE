"""Central configuration. Every knob is overridable via environment variables (.env)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

ROOT_DIR: Path = Path(__file__).resolve().parent.parent

try:  # optional dependency
    from dotenv import load_dotenv

    load_dotenv(ROOT_DIR / ".env")
except ImportError:  # pragma: no cover
    pass


def _env_bool(name: str, default: bool) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


Provider = Literal["groq", "anthropic", "offline"]

DEFAULT_MODELS: dict[str, tuple[str, str]] = {   # provider -> (reasoning, fast)
    "groq": ("openai/gpt-oss-120b", "llama-3.3-70b-versatile"),
    "anthropic": ("claude-sonnet-5-5", "claude-haiku-5-5"),
}


def _resolve_provider() -> Provider:
    """CP_PROVIDER=groq|anthropic|offline|auto. 'auto' picks the first provider with a key."""
    wanted = os.getenv("CP_PROVIDER", "auto").strip().lower()
    if _env_bool("CP_OFFLINE", False) or wanted == "offline":
        return "offline"
    if wanted == "groq":
        return "groq" if os.getenv("GROQ_API_KEY") else "offline"
    if wanted == "anthropic":
        return "anthropic" if os.getenv("ANTHROPIC_API_KEY") else "offline"
    if os.getenv("GROQ_API_KEY"):
        return "groq"
    if os.getenv("ANTHROPIC_API_KEY"):
        return "anthropic"
    return "offline"


@dataclass(frozen=True)
class Settings:
    # --- LLM ---------------------------------------------------------------
    provider: Provider = field(default_factory=_resolve_provider)
    # Reasoning-heavy agents (Threat Intel, IR Executive) use the stronger model.
    reasoning_model_override: str | None = field(default_factory=lambda: os.getenv("CP_REASONING_MODEL"))
    fast_model_override: str | None = field(default_factory=lambda: os.getenv("CP_FAST_MODEL"))
    temperature: float = 0.0
    max_tool_iterations: int = 6

    # --- Privacy -----------------------------------------------------------
    # Pseudonymise usernames, hostnames and internal IPs before anything reaches an LLM.
    redact_pii: bool = field(default_factory=lambda: _env_bool("CP_REDACT_PII", True))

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
    beacon_min_events: int = 6               # periodic connections needed to call it beaconing
    beacon_max_jitter: float = 0.15          # coefficient of variation of the intervals
    scan_min_targets: int = 10               # distinct internal hosts contacted in one window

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
        return self.provider != "offline"

    @property
    def reasoning_model(self) -> str:
        return self.reasoning_model_override or DEFAULT_MODELS.get(self.provider, ("-", "-"))[0]

    @property
    def fast_model(self) -> str:
        return self.fast_model_override or DEFAULT_MODELS.get(self.provider, ("-", "-"))[1]

    @property
    def llm_label(self) -> str:
        return "offline rule-based" if self.provider == "offline" else f"{self.provider} · {self.reasoning_model}"


SETTINGS = Settings()

SEVERITY_ORDER: dict[str, int] = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
