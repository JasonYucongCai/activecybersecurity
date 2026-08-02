"""
ActiveCyberOffense — Configuration
==================================
Loads API keys / settings from the shared LLMs/.env (same canonical env
used by agentic_check), plus toolkit-specific options.

Env vars used:
  SHODAN_API_KEY      — Shodan (MIT SDK)  → attacker device intel
  GREYNOISE_API_KEY   — GreyNoise (MIT)   → noise vs malicious
  ABUSEIPDB_API_KEY   — AbuseIPDB (HTTP)  → abuse category score
  OTX_API_KEY         — AlienVault OTX    → threat intel
  VIRUSTOTAL_API_KEY  — VirusTotal        → malware indicators

The offense toolkit degrades gracefully: any missing key simply disables
that enrichment source (never crashes a strike).
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Dict

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CANONICAL_ENV = PROJECT_ROOT / "agentic_check" / "LLMs" / ".env"
TOOLKIT_DIR = Path(__file__).resolve().parent
LOG_DIR = TOOLKIT_DIR / "logs"
DATA_DIR = TOOLKIT_DIR / "data"
HOSTS_BACKUP = TOOLKIT_DIR / "data" / "hosts.backup"

DEFAULT_TARPIT_PORT = 4444      # deception listener port for tarpit tool
FIREWALL_RULE_PREFIX = "ACO-BLOCK-"   # Windows Firewall rule name prefix

# Default abuse-report recipients (used if RDAP contact lookup fails)
DEFAULT_ABUSE_CERT = "cert@cert.org"


def ensure_dirs() -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    DATA_DIR.mkdir(parents=True, exist_ok=True)


def load_env() -> Dict[str, str]:
    """Load the canonical .env (agentic_check/LLMs/.env) plus os.environ."""
    cfg: Dict[str, str] = {}
    if CANONICAL_ENV.exists():
        for line in CANONICAL_ENV.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, _, v = line.partition("=")
            k, v = k.strip(), v.strip().strip('"').strip("'")
            if k and k not in cfg:
                cfg[k] = v
                os.environ.setdefault(k, v)
    for k in ("SHODAN_API_KEY", "GREYNOISE_API_KEY", "ABUSEIPDB_API_KEY",
              "OTX_API_KEY", "VIRUSTOTAL_API_KEY"):
        cfg[k] = cfg.get(k) or os.environ.get(k, "")
    return cfg


def api_key(name: str) -> str:
    """Return an API key value ('' if not configured)."""
    return load_env().get(name, "") or os.environ.get(name, "")


ensure_dirs()
