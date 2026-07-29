"""
ActiveCyberDefense — Shared Database Layer & Configuration
===========================================================
Cross-tier persistent storage + shared patterns + monitoring state.
All three tiers import from here — the single shared module.

Schema (findings.json):
  ... (see upsert_finding)

Flow:
  Standard  → writes findings at flag_level=1
  Agentic   → reads level-1, reviews → upgrades to level-2 (confirmed/false_positive)
  Advanced  → reads level-1/2, deep analyzes → upgrades to level-3
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
AGENTIC_ENV = PROJECT_ROOT / "agentic_check" / "LLMs" / ".env"
STATUS_FILE = PROJECT_ROOT / "ui" / "assets" / "monitor_status.json"
DB_DIR = PROJECT_ROOT / "database"
DB_FILE = DB_DIR / "findings.json"

DB_DIR.mkdir(parents=True, exist_ok=True)
(DB_DIR / "history").mkdir(exist_ok=True)

# ── Stop Events (thread-safe) ────────────────────────────────
_STOP_EVENTS: Dict[str, threading.Event] = {}

# ── Pattern Dictionaries ─────────────────────────────────────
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


# ── Utilities ────────────────────────────────────────────────

def load_env() -> Dict[str, str]:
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
    import ipaddress
    try:
        o = ipaddress.ip_address(ip)
        if o.is_loopback: return "loopback"
        if o.is_private: return "private"
        if o.is_multicast: return "multicast"
        if o.is_link_local: return "link_local"
        return "public"
    except ValueError:
        return "unknown"


# ── Monitoring State ─────────────────────────────────────────

def save_monitor_status(tier_id: str, mode: str, results: Optional[Dict] = None):
    status = _load_status()
    status[tier_id] = {
        "mode": mode,
        "last_run": datetime.now().isoformat(timespec="seconds"),
        "last_results": results,
    }
    STATUS_FILE.parent.mkdir(parents=True, exist_ok=True)
    STATUS_FILE.write_text(json.dumps(status, indent=2, default=str), encoding="utf-8")


def get_monitor_status() -> Dict[str, Any]:
    return _load_status()


def _load_status() -> Dict[str, Any]:
    if STATUS_FILE.exists():
        try:
            return json.loads(STATUS_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {"standard": {"mode": "idle"}, "agentic": {"mode": "idle"}, "advanced": {"mode": "idle"}}


def _make_id(category: str, key: str) -> str:
    """Generate a deterministic finding ID from category + key."""
    return hashlib.sha256(f"{category}:{key}".encode()).hexdigest()[:16]


def _load_db() -> Dict[str, Any]:
    """Load the findings database from disk."""
    if DB_FILE.exists():
        try:
            return json.loads(DB_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {"findings": {}, "system": {}, "stats": {"total": 0, "by_level": {1: 0, 2: 0, 3: 0}, "by_status": {}}}


def _save_db(data: Dict[str, Any]) -> None:
    """Save the findings database. Also writes a history snapshot."""
    data["stats"] = _compute_stats(data)
    DB_FILE.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    # History snapshot
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    hist_file = DB_DIR / "history" / f"findings_{ts}.json"
    hist_file.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")


def _compute_stats(data: Dict) -> Dict:
    findings = data.get("findings", {})
    stats = {"total": len(findings), "by_level": defaultdict(int), "by_status": defaultdict(int)}
    for f in findings.values():
        stats["by_level"][f.get("flag_level", 1)] += 1
        stats["by_status"][f.get("status", "unreviewed")] += 1
    stats["by_level"] = dict(stats["by_level"])
    stats["by_status"] = dict(stats["by_status"])
    return stats


# ═══════════════════════════════════════════════════════════════
#  FINDING CRUD
# ═══════════════════════════════════════════════════════════════

def upsert_finding(
    tier: str,                    # "standard" | "agentic" | "advanced"
    category: str,                # "process" | "network" | "persistence" | "dll"
    key: str,                     # unique key within category (e.g., "pid:1234", "conn:1.2.3.4:443")
    flag_level: int,              # 1, 2, or 3
    status: str = "unreviewed",   # "unreviewed" | "confirmed" | "false_positive" | "escalated"
    severity: str = "medium",     # "low" | "medium" | "high" | "critical"
    flags: Optional[List[str]] = None,
    detail: Optional[Dict[str, Any]] = None,
    mitre_techniques: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Insert or update a finding. Tier results accumulate across calls."""
    db = _load_db()
    fid = _make_id(category, key)
    now = datetime.now().isoformat(timespec="seconds")

    if fid not in db["findings"]:
        db["findings"][fid] = {
            "id": fid,
            "category": category,
            "key": key,
            "severity": severity,
            "flag_level": flag_level,
            "status": status,
            "mitre_techniques": mitre_techniques or [],
            "tier_results": {},
            "created": now,
            "last_updated": now,
        }

    finding = db["findings"][fid]
    finding["last_updated"] = now

    # Update tier results (accumulate, not overwrite)
    finding["tier_results"][tier] = {
        "flag_level": flag_level,
        "severity": severity,
        "status": status,
        "flags": flags or [],
        "detail": detail or {},
        "mitre_techniques": mitre_techniques or [],
        "timestamp": now,
    }

    # Upgrade flag_level to the max tier that has touched this
    max_level = max((v.get("flag_level", 0) for v in finding["tier_results"].values()), default=flag_level)
    finding["flag_level"] = max_level

    # Status: last tier's status wins (agentic/advanced review overrides standard)
    tier_order = ["standard", "agentic", "advanced"]
    for t in reversed(tier_order):
        if t in finding["tier_results"]:
            finding["status"] = finding["tier_results"][t].get("status", "unreviewed")
            finding["severity"] = finding["tier_results"][t].get("severity", "medium")
            finding["mitre_techniques"] = finding["tier_results"][t].get("mitre_techniques", [])
            break

    _save_db(db)
    return finding


def get_findings(
    tier: Optional[str] = None,
    flag_level: Optional[int] = None,
    status: Optional[str] = None,
    category: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Query findings by optional filters."""
    db = _load_db()
    results = []
    for f in db.get("findings", {}).values():
        if tier and tier not in (f.get("tier_results") or {}):
            continue
        if flag_level is not None and f.get("flag_level") != flag_level:
            continue
        if status and f.get("status") != status:
            continue
        if category and f.get("category") != category:
            continue
        results.append(f)
    return sorted(results, key=lambda f: f.get("last_updated", ""), reverse=True)


def get_findings_by_tier(tier: str) -> List[Dict[str, Any]]:
    """Get findings last touched by a specific tier, ordered by recency."""
    return sorted(
        [f for f in _load_db().get("findings", {}).values() if tier in (f.get("tier_results") or {})],
        key=lambda f: f["tier_results"][tier].get("timestamp", ""), reverse=True,
    )


def get_unreviewed(flag_level: int = 1) -> List[Dict[str, Any]]:
    """Get findings that need review at a given level."""
    return [f for f in _load_db().get("findings", {}).values()
            if f.get("flag_level") == flag_level and f.get("status") == "unreviewed"]


def clear_all():
    """Clear the database."""
    _save_db({"findings": {}, "system": {}, "stats": {"total": 0, "by_level": {1: 0, 2: 0, 3: 0}, "by_status": {}}})


# ═══════════════════════════════════════════════════════════════
#  SYSTEM STATE (shared header data)
# ═══════════════════════════════════════════════════════════════

def update_system_state(metrics: Dict[str, Any]) -> None:
    """Update the shared system state (CPU, RAM, hostname, etc.)."""
    db = _load_db()
    metrics["updated"] = datetime.now().isoformat(timespec="seconds")
    db["system"] = metrics
    _save_db(db)


def get_system_state() -> Dict[str, Any]:
    """Get the latest system state for the shared header."""
    return _load_db().get("system", {})


def get_stats() -> Dict[str, Any]:
    """Get database statistics."""
    db = _load_db()
    return db.get("stats", {"total": 0, "by_level": {1: 0, 2: 0, 3: 0}, "by_status": {}})


def get_full_state() -> Dict[str, Any]:
    """Get the full database state for the API."""
    db = _load_db()
    return {
        "system": db.get("system", {}),
        "stats": db.get("stats", {"total": 0, "by_level": {1: 0, 2: 0, 3: 0}, "by_status": {}}),
        "findings": list(db.get("findings", {}).values()),
    }


# ═══════════════════════════════════════════════════════════════
#  QUICK TEST
# ═══════════════════════════════════════════════════════════════

if __name__ == "__main__":
    clear_all()
    print("DB cleared.")

    # Standard writes
    f = upsert_finding("standard", "process", "pid:1234", flag_level=1, severity="medium",
                       flags=["suspicious_cmd"], detail={"name": "weird.exe", "pid": 1234})
    print(f"Standard wrote: {f['id']} level={f['flag_level']} status={f['status']}")

    # Agentic reviews → upgrades
    f = upsert_finding("agentic", "process", "pid:1234", flag_level=2, status="confirmed",
                       severity="high", flags=["confirmed_suspicious"], detail={"name": "weird.exe", "pid": 1234, "signed": False})
    print(f"Agentic reviewed: {f['id']} level={f['flag_level']} status={f['status']}")

    # Advanced deep analyzes → level 3
    f = upsert_finding("advanced", "process", "pid:1234", flag_level=3, status="escalated",
                       severity="critical", mitre_techniques=["T1055"], detail={"name": "weird.exe", "entropy": 7.8})
    print(f"Advanced escalated: {f['id']} level={f['flag_level']} status={f['status']} severity={f['severity']}")

    st = get_stats()
    print(f"Stats: {st}")
    print(f"Unreviewed: {len(get_unreviewed(1))}")
    fs = get_full_state()
    print(f"Full state keys: {list(fs.keys())}")
