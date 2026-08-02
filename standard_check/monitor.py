#!/usr/bin/env python3
"""
Standard Check — Continuous Monitor Script
==========================================
The "Monitor" button enacts THIS script. It runs in its own process
and re-runs the comprehensive check every N seconds, updating
monitor_status in the decentralized DB each cycle.

    python standard_check/monitor.py --interval 60 [--cycles 0]

--cycles 0 = run forever (default). Ctrl+C to stop.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from standard_check.run_once import run_once  # noqa: E402


def monitor(interval: int, cycles: int) -> None:
    try:
        from database import save_monitor_status
    except Exception:
        save_monitor_status = None

    if save_monitor_status:
        save_monitor_status("standard", "continuous", {"status": "started"})

    cycle = 0
    while True:
        cycle += 1
        try:
            results = run_once()
            results["cycle"] = cycle
            if save_monitor_status:
                first = results["layers"][0] if results["layers"] else {}
                save_monitor_status("standard", "continuous", {
                    "cycle": cycle, "elapsed": results.get("elapsed", 0),
                    "flags": results.get("total_flags", 0),
                    "hostname": first.get("hostname", "?"),
                    "ram_pct": first.get("ram_pct", 0),
                    "processes": first.get("processes", 0),
                })
        except Exception:
            pass
        if cycles and cycle >= cycles:
            break
        time.sleep(interval)

    if save_monitor_status:
        save_monitor_status("standard", "idle", None)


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
