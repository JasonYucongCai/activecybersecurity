"""
ActiveCyberOffense — Unified Configuration
===========================================
Config for the agentic_offense counter-strike agent.

Loads API keys from the canonical `agentic_check/LLMs/.env` (shared with the
defense platform) — no duplicate key storage. Model defaults to
**deepseek-v4-flash** for fast, low-cost agentic counter-strike turns.

PowerShell settings control the agent's shell execution capability:
  PS_TIMEOUT_SECONDS   — cap per-command runtime
  PS_MAX_OUTPUT_CHARS  — truncate captured output
  PS_DENY_PATTERNS     — block obviously destructive / exfiltration commands
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Dict

_PROJECT_ROOT = Path(__file__).resolve().parent
_CANONICAL_ENV = _PROJECT_ROOT.parent / "agentic_check" / "LLMs" / ".env"
_LOCAL_ENV = _PROJECT_ROOT / "LLMs" / ".env"


class Config:
    """Centralized configuration for the agentic_offense agent."""

    # ── Paths ────────────────────────────────────────────────
    _PROJECT_ROOT = _PROJECT_ROOT
    WORKSPACE_ROOT = _PROJECT_ROOT.parent
    LOG_DIR = _PROJECT_ROOT / "logs"
    POWER_SHELL_LOG = LOG_DIR / "powershell_history.log"
    AGENT_LOG = LOG_DIR / "agent_actions.log"

    # ── DeepSeek (FLASH — fast agentic strikes) ─────────────
    DEEPSEEK_API_KEY: str = ""
    DEEPSEEK_BASE_URL: str = "https://api.deepseek.com"
    DEEPSEEK_MODEL: str = "deepseek-v4-flash"
    DEEPSEEK_MAX_TOKENS: int = 8192
    DEEPSEEK_TEMPERATURE: float = 0.2
    DEEPSEEK_THINKING: str = ""          # flash: thinking disabled
    # engine-compat aliases
    TEMPERATURE: float = 0.2
    MAX_TOKENS: int = 8192

    # ── PowerShell capability ───────────────────────────────
    PS_EXECUTABLE: str = "powershell.exe"
    PS_TIMEOUT_SECONDS: int = 60
    PS_MAX_OUTPUT_CHARS: int = 6000
    PS_DENY_PATTERNS: tuple = (
        r"(?i)Remove-Item\s+-Recurse\s+[A-Z]:\\$",      # wipe a drive root
        r"(?i)Format-Volume",                            # destroy volumes
        r"(?i)Clear-Disk", r"(?i)Initialize-Disk",
        r"(?i)Stop-Computer", r"(?i)Restart-Computer",
        r"(?i)shutdown\s+/-s", r"(?i)shutdown\s+/-r",
        r"(?i)Set-MpPreference\s+-DisableRealtimeMonitoring\s+\$true",  # kill AV
        r"(?i)Remove-Item\s+.*\\Windows\\System32",
        r"(?i)Invoke-WebRequest.*-OutFile.*\\Windows",
        r"(?i)Disable-WindowsOptionalFeature",
        r"(?i)Set-ExecutionPolicy\s+Unrestricted",       # change policy silently
    )

    # ── Output / misc ───────────────────────────────────────
    OUTPUT_DIR: str = "./cyber_offense_outputs"
    LOG_LEVEL: str = "INFO"
    MAX_AGENT_ROUNDS: int = 12

    _loaded: bool = False

    # ── Loaders ─────────────────────────────────────────────
    @classmethod
    def _load(cls) -> None:
        if cls._loaded:
            return
        cls._loaded = True
        cls.LOG_DIR.mkdir(parents=True, exist_ok=True)

        env_paths = [_LOCAL_ENV, _CANONICAL_ENV]
        for ep in env_paths:
            if ep and ep.exists():
                for line in ep.read_text(encoding="utf-8").splitlines():
                    line = line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    k, _, v = line.partition("=")
                    k, v = k.strip(), v.strip().strip('"').strip("'")
                    if not k or not v:
                        continue
                    # The offense agent ALWAYS uses flash unless an explicit
                    # OFFENSE_DEEPSEEK_MODEL override exists. Never inherit
                    # the defense agent's pro-model default from the .env.
                    if k == "DEEPSEEK_MODEL":
                        continue
                    if hasattr(cls, k):
                        cur = getattr(cls, k)
                        if isinstance(cur, bool):
                            v = str(v).lower() in ("1", "true", "yes", "on")
                        elif isinstance(cur, int):
                            try:
                                v = int(v)
                            except ValueError:
                                continue
                        elif isinstance(cur, float):
                            try:
                                v = float(v)
                            except ValueError:
                                continue
                        setattr(cls, k, v)
                    os.environ.setdefault(k, str(v))

        # Offense model: flash by default, override via OFFENSE_DEEPSEEK_MODEL
        override = os.environ.get("OFFENSE_DEEPSEEK_MODEL", "").strip()
        cls.DEEPSEEK_MODEL = override or "deepseek-v4-flash"

    @classmethod
    def get_model(cls) -> str:
        cls._load()
        return cls.DEEPSEEK_MODEL

    @classmethod
    def is_configured(cls) -> bool:
        cls._load()
        return bool(cls.DEEPSEEK_API_KEY)

    @classmethod
    def as_dict(cls) -> Dict[str, Any]:
        cls._load()
        return {k: getattr(cls, k) for k in dir(cls)
                if k.isupper() and not k.startswith("_")}

    @classmethod
    def is_ps_denied(cls, script: str) -> str:
        """Return the matched deny pattern or '' if the script is allowed."""
        for pat in cls.PS_DENY_PATTERNS:
            if re.search(pat, script):
                return pat
        return ""


Config._load()
