"""
Advanced Check — Decentralized Tier Package
===========================================
The advanced check is a collection of standalone tool scripts (wrapping
the forensic modules) plus comprehensive orchestrator scripts that run
in their OWN processes:

    advanced_check/modules/*.py   — the 8 forensic modules
    advanced_check/tools/*.py     — each capability its own script
    advanced_check/run_once.py    — One-Time button → own process
    advanced_check/monitor.py     — Monitor button  → own process

This package exposes the legacy API (run_once / start_monitoring /
stop_monitoring) by spawning the orchestrator scripts as subprocesses.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from pathlib import Path
from typing import Dict

from database import save_monitor_status

TIER_ID = "advanced"
TIER_NAME = "Advanced Check"

_PKG_DIR = Path(__file__).resolve().parent
RUN_ONCE_SCRIPT = _PKG_DIR / "run_once.py"
MONITOR_SCRIPT = _PKG_DIR / "monitor.py"

# local stop events (per-package — avoids importing tiers/ which cycles)
_STOP_EVENTS: Dict[str, threading.Event] = {}
_monitor_procs: Dict[str, subprocess.Popen] = {}
_procs_lock = threading.Lock()


def run_once(timeout: int = 900) -> dict:
    """Enact the comprehensive One-Time advanced check in its own process."""
    try:
        proc = subprocess.run(
            [sys.executable, str(RUN_ONCE_SCRIPT)],
            capture_output=True, text=True, timeout=timeout,
            encoding="utf-8", errors="replace",
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return json.loads(proc.stdout)
        return {"ok": False, "tier_id": TIER_ID,
                "error": proc.stderr.strip()[:500] or "empty output"}
    except subprocess.TimeoutExpired:
        return {"ok": False, "tier_id": TIER_ID,
                "error": f"advanced check timed out after {timeout}s"}
    except Exception as e:
        return {"ok": False, "tier_id": TIER_ID, "error": str(e)}


def start_monitoring(interval_seconds: int = 60) -> threading.Thread:
    """Spawn the continuous monitor script as its OWN process."""
    _STOP_EVENTS[TIER_ID] = threading.Event()
    stop_flag = _STOP_EVENTS[TIER_ID]

    def _spawn():
        save_monitor_status(TIER_ID, "continuous", {"status": "starting"})
        try:
            proc = subprocess.Popen(
                [sys.executable, str(MONITOR_SCRIPT),
                 "--interval", str(interval_seconds)],
                cwd=str(_PKG_DIR.parent),
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            with _procs_lock:
                _monitor_procs[TIER_ID] = proc
            proc.wait()
            with _procs_lock:
                _monitor_procs.pop(TIER_ID, None)
            if stop_flag.is_set():
                save_monitor_status(TIER_ID, "idle", None)
        except Exception:
            pass

    t = threading.Thread(target=_spawn, daemon=True, name="acd-advanced-monitor")
    t.start()
    return t


def stop_monitoring():
    """Signal the monitor subprocess to stop (and kill if needed)."""
    if TIER_ID in _STOP_EVENTS:
        _STOP_EVENTS[TIER_ID].set()
        del _STOP_EVENTS[TIER_ID]
    with _procs_lock:
        proc = _monitor_procs.pop(TIER_ID, None)
    if proc is not None and proc.poll() is None:
        try:
            proc.terminate()
        except Exception:
            pass
    save_monitor_status(TIER_ID, "idle", None)
