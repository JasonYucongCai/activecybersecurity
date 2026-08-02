"""
database — Shared Patterns & Utilities
======================================
Shared heuristics used by the tier tool scripts (process review,
network review), plus the canonical .env loader.

These lived in the old `tiers/database.py`; with the full flatten they
belong to the database package (the shared "knowledge" the tools and
agents read/write against).
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Dict

PROJECT_ROOT = Path(__file__).resolve().parent.parent
AGENTIC_ENV = PROJECT_ROOT / "agentic_check" / "LLMs" / ".env"


def load_env() -> Dict[str, str]:
    """Load the canonical agentic_check/LLMs/.env into os.environ."""
    cfg: Dict[str, str] = {}
    if AGENTIC_ENV.exists():
        for line in AGENTIC_ENV.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, _, v = line.partition("=")
            k, v = k.strip(), v.strip().strip('"').strip("'")
            if k:
                cfg[k] = v
                os.environ[k] = v
    return cfg


def ip_scope(ip: str) -> str:
    """Classify an IP: loopback | private | multicast | link_local | public."""
    import ipaddress
    try:
        o = ipaddress.ip_address(ip)
        if o.is_loopback:
            return "loopback"
        if o.is_private:
            return "private"
        if o.is_multicast:
            return "multicast"
        if o.is_link_local:
            return "link_local"
        return "public"
    except ValueError:
        return "unknown"


# ── Pattern dictionaries (shared heuristics) ─────────────────
SUSPICIOUS_NAMES = {
    "mimikatz.exe", "procdump.exe", "psexec.exe", "nc.exe", "netcat.exe",
    "ncat.exe", "rundll32.exe", "regsvr32.exe", "mshta.exe", "wscript.exe",
    "cscript.exe",
}
SUSPICIOUS_CMDS = [
    r"encodedcommand", r"frombase64string", r"downloadstring",
    r"invoke-webrequest", r"iex\b", r"bypass", r"hidden",
    r"credential", r"dump", r"lsass", r"reverse",
]
TEMP_MARKERS = [r"\\temp\\", r"\\tmp\\", r"\\appdata\\local\\temp\\", r"/tmp/"]
SENSITIVE_PORTS = {21, 22, 23, 135, 139, 445, 3389, 5985, 5986, 5900}
COMMON_PORTS = {20, 21, 22, 25, 53, 80, 110, 123, 143, 443, 445, 465, 587, 993, 995, 3389}
