#!/usr/bin/env python3
"""
Advanced Check — Continuous Monitor Script
==========================================
The "Monitor" button enacts THIS script. Runs in its own process and
re-runs the comprehensive advanced check every N seconds, updating
monitor_status in the DB.

    python advanced_check/monitor.py --interval 60 [--cycles 0]
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from advanced_check.run_once import run_once  # noqa: E402


def monitor(interval: int, cycles: int) -> None:
    try:
        from database import save_monitor_status
    except Exception:
        save_monitor_status = None

    if save_monitor_status:
        save_monitor_status("advanced", "continuous", {"status": "started"})

    cycle = 0
    while True:
        cycle += 1
        try:
            results = run_once()
            results["cycle"] = cycle
            if save_monitor_status:
                mods_ok = sum(1 for m in results["modules"] if m.get("status") == "ok")
                mods_err = sum(1 for m in results["modules"] if m.get("status") == "error")
                save_monitor_status("advanced", "continuous", {
                    "cycle": cycle, "elapsed": results.get("elapsed", 0),
                    "modules_ok": mods_ok, "modules_error": mods_err,
                })
        except Exception:
            pass
        if cycles and cycle >= cycles:
            break
        time.sleep(interval)

    if save_monitor_status:
        save_monitor_status("advanced", "idle", None)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--interval", type=int, default=60)
    ap.add_argument("--cycles", type=int, default=0)
    args = ap.parse_args()
    try:
        monitor(args.interval, args.cycles)
    except KeyboardInterrupt:
        print("\nMonitor stopped.")


if __name__ == "__main__":
    main()
