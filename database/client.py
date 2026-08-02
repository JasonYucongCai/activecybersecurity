"""
database — Database Client (auto-spawn + concurrent RPC)
========================================================
Transparent client for the decentralized database server. Every tier,
tool script, agent and portal uses these functions.

Decentralized behavior:
  • if the DB server process is not running, the client AUTO-SPAWNS it
    (python -m database.server) as its own subprocess
  • all calls are HTTP JSON-RPC to 127.0.0.1:8767 → fully parallel
  • a process-wide lock avoids stampeding on spawn detection
  • server uses WAL + thread-local connections → concurrent reads,
    serialized writes (see database/server.py)
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.request import Request, urlopen

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

HOST = "127.0.0.1"
PORT = 8767
BASE = f"http://{HOST}:{PORT}"

_spawn_lock = threading.Lock()
_proc: Optional[subprocess.Popen] = None


# ════════════════════════════════════════════════════════════════
# Server lifecycle (auto-spawn)
# ════════════════════════════════════════════════════════════════

def _server_alive(timeout: float = 1.0) -> bool:
    try:
        with urlopen(f"{BASE}/health", timeout=timeout) as r:
            return r.status == 200
    except Exception:
        return False


def ensure_server() -> bool:
    """Make sure the DB server process is running (auto-spawn if needed)."""
    global _proc
    if _server_alive():
        return True
    with _spawn_lock:
        if _server_alive():
            return True
        if _proc is not None and _proc.poll() is None:
            return _server_alive(2.0)
        devnull = subprocess.DEVNULL
        try:
            _proc = subprocess.Popen(
                [sys.executable, "-m", "database.server",
                 "--host", HOST, "--port", str(PORT)],
                cwd=str(_PROJECT_ROOT),
                stdout=devnull, stderr=devnull,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except Exception:
            return False
        for _ in range(25):
            if _server_alive():
                return True
            time.sleep(0.2)
        return _server_alive()


def rpc(method: str, params: Optional[Dict] = None, timeout: float = 30.0):
    """Call a DB server method. Auto-spawns the server on first use."""
    if not ensure_server():
        raise ConnectionError("database server not reachable at " + BASE)
    body = json.dumps({"method": method, "params": params or {}}).encode()
    req = Request(f"{BASE}/rpc", data=body,
                  headers={"Content-Type": "application/json"})
    with urlopen(req, timeout=timeout) as r:
        resp = json.loads(r.read().decode("utf-8"))
    if not resp.get("ok"):
        raise RuntimeError(resp.get("error", "rpc failed"))
    return resp.get("result")


def shutdown_server() -> None:
    global _proc
    if _proc is not None and _proc.poll() is None:
        _proc.terminate()
        try:
            _proc.wait(timeout=3)
        except Exception:
            _proc.kill()
    _proc = None


# ════════════════════════════════════════════════════════════════
# Public API (identical to legacy tiers/database.py)
# ════════════════════════════════════════════════════════════════

def upsert_finding(tier, category, key, flag_level=1, status="unreviewed",
                   severity="medium", flags=None, detail=None,
                   mitre_techniques=None) -> Dict:
    return rpc("upsert_finding", {
        "tier": tier, "category": category, "key": key,
        "flag_level": flag_level, "status": status, "severity": severity,
        "flags": flags or [], "detail": detail or {},
        "mitre_techniques": mitre_techniques or [],
    })


def get_findings(tier=None, flag_level=None, status=None, category=None) -> List[Dict]:
    return rpc("get_findings", {
        "tier": tier, "flag_level": flag_level,
        "status": status, "category": category,
    }) or []


def get_findings_by_tier(tier: str) -> List[Dict]:
    return rpc("get_findings_by_tier", {"tier": tier}) or []


def get_unreviewed(flag_level: int = 1) -> List[Dict]:
    return rpc("get_unreviewed", {"flag_level": flag_level}) or []


def clear_all() -> None:
    rpc("clear_all")


def update_system_state(metrics: Dict) -> None:
    rpc("update_system_state", {"metrics": metrics})


def get_system_state() -> Dict:
    return rpc("get_system_state") or {}


def get_stats() -> Dict:
    return rpc("get_stats") or {"total": 0, "by_level": {}, "by_status": {}}


def get_full_state() -> Dict:
    return rpc("get_full_state") or {"system": {}, "stats": {}, "findings": []}


def save_monitor_status(tier_id: str, mode: str, results: Optional[Dict] = None) -> None:
    rpc("save_monitor_status", {"tier_id": tier_id, "mode": mode,
                                "results": results or {}})


def get_monitor_status() -> Dict:
    return rpc("get_monitor_status") or {}


# Legacy path constants kept for backward compatibility
PROJECT_ROOT = _PROJECT_ROOT
AGENTIC_ENV = _PROJECT_ROOT / "agentic_check" / "LLMs" / ".env"
STATUS_FILE = _PROJECT_ROOT / "ui" / "assets" / "monitor_status.json"
DB_DIR = _PROJECT_ROOT / "database"
DB_FILE = _PROJECT_ROOT / "database" / "findings.json"
