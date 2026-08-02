"""
ActiveCyberDefense — Unified Configuration
===========================================
Single config class for all agents (Codex, Copilot), LLM providers,
and security tier modules. Loads from agentic_check/LLMs/.env.

This bridges the codex_agent/engine.py and LLMs/deepseek/provider.py
`from config import Config` imports.
"""

from __future__ import annotations

import os
import json
from pathlib import Path
from typing import Any


class Config:
    """Centralized configuration loaded from agentic_check/LLMs/.env."""

    # ── Paths ────────────────────────────────────────────────
    _PROJECT_ROOT = Path(__file__).resolve().parent
    _ENV_PATH = _PROJECT_ROOT / "LLMs" / ".env"
    WORKSPACE_ROOT = _PROJECT_ROOT.parent

    # ── Keys (loaded from .env) ──────────────────────────────
    DEEPSEEK_API_KEY: str = ""
    DEEPSEEK_BASE_URL: str = "https://api.deepseek.com"
    DEEPSEEK_MODEL: str = "deepseek-v4-pro"
    DEEPSEEK_MAX_TOKENS: int = 384000
    DEEPSEEK_TEMPERATURE: float = 0.3
    DEEPSEEK_THINKING: str = ""
    DEEPSEEK_REASONING_EFFORT: str = "high"

    GROK_API_KEY: str = ""
    GROK_BASE_URL: str = "https://api.x.ai/v1"
    GROK_MODEL: str = "grok-4"

    VIRUSTOTAL_API_KEY: str = ""
    ABUSEIPDB_API_KEY: str = ""
    OTX_API_KEY: str = ""
    MISP_API_KEY: str = ""
    MISP_URL: str = ""

    PUSHOVER_USER: str = ""
    PUSHOVER_TOKEN: str = ""

    OUTPUT_DIR: str = "./cyber_defense_outputs"
    BASELINE_DIR: str = "./security_baselines"
    LOG_LEVEL: str = "INFO"

    _loaded: bool = False

    @classmethod
    def _load(cls) -> None:
        """Populate class attributes from .env once."""
        if cls._loaded:
            return
        cls._loaded = True

        # Load from LLMs/.env
        env_paths = [
            cls._ENV_PATH,
            cls._PROJECT_ROOT.parent / "LLMs" / ".env",
        ]
        for ep in env_paths:
            if ep.exists():
                for line in ep.read_text(encoding="utf-8").splitlines():
                    line = line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    k, _, v = line.partition("=")
                    k, v = k.strip(), v.strip().strip('"').strip("'")
                    if not k or not v:
                        continue
                    if hasattr(cls, k):
                        # Type-coerce
                        current = getattr(cls, k)
                        if isinstance(current, int):
                            try: v = int(v)
                            except ValueError: pass
                        elif isinstance(current, float):
                            try: v = float(v)
                            except ValueError: pass
                        setattr(cls, k, v)
                    os.environ[k] = str(v)

    @classmethod
    def get_model(cls) -> str:
        """Return the DEFAULT model. Codex engines can override."""
        cls._load()
        return cls.DEEPSEEK_MODEL

    # ── Engine-compat aliases (CodexEngine reads these) ──────
    @classmethod
    def _sync_aliases(cls) -> None:
        """Mirror DEEPSEEK_* settings onto the engine-compat names."""
        cls.TEMPERATURE = cls.DEEPSEEK_TEMPERATURE
        cls.MAX_TOKENS = cls.DEEPSEEK_MAX_TOKENS

    @classmethod
    def is_configured(cls) -> bool:
        cls._load()
        cls._sync_aliases()
        return bool(cls.DEEPSEEK_API_KEY)

    @classmethod
    def as_dict(cls) -> dict:
        cls._load()
        return {
            k: getattr(cls, k) for k in dir(cls)
            if k.isupper() and not k.startswith("_")
        }


# ── Auto-load on import (once) ──────────────────────────────
Config._load()
Config._sync_aliases()
