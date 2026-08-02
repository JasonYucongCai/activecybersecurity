#!/usr/bin/env python3
"""
Standard Check — Tool 1/5: System Baseline
==========================================
Standalone script: captures system metrics (CPU/RAM/disk/boot/network
interfaces). Prints JSON to stdout; writes system state to the
decentralized database.

Run it as its own process:
    python standard_check/tools/system_baseline.py
"""

from __future__ import annotations

import json
import socket
import sys
from datetime import datetime
from pathlib import Path

import psutil

# Project root on path so database + tiers resolve
ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def run() -> dict:
    mem = psutil.virtual_memory()
    baseline = {
        "name": "System Baseline",
        "hostname": socket.gethostname(),
        "os": __import__("platform").platform(),
        "boot": datetime.fromtimestamp(psutil.boot_time()).strftime("%Y-%m-%d %H:%M"),
        "cpu_cores": psutil.cpu_count(logical=True),
        "ram_gb": round(mem.total / (1024 ** 3), 1),
        "ram_pct": mem.percent,
        "processes": len(list(psutil.process_iter())),
        "disks": [],
    }
    for part in psutil.disk_partitions(all=False):
        try:
            u = psutil.disk_usage(part.mountpoint)
            baseline["disks"].append({
                "device": part.device, "total_gb": round(u.total / (1024 ** 3)),
                "free_gb": round(u.free / (1024 ** 3)), "pct": u.percent,
            })
        except Exception:
            pass
    # network interfaces
    try:
        baseline["interfaces"] = [a.address for a in psutil.net_if_addrs().get("以太网") or []
                                  or list(psutil.net_if_addrs().values())[:1][0]][:8]
    except Exception:
        baseline["interfaces"] = []

    # persist system state to the decentralized DB
    try:
        from database import update_system_state
        update_system_state({
            "hostname": baseline["hostname"], "os": baseline["os"],
            "boot": baseline["boot"], "cpu_cores": baseline["cpu_cores"],
            "ram_gb": baseline["ram_gb"], "ram_pct": baseline["ram_pct"],
            "processes": baseline["processes"], "disks": baseline.get("disks", []),
        })
    except Exception:
        pass
    return baseline


def main():
    sys.stdout.buffer.write(json.dumps(run(), ensure_ascii=True).encode("utf-8"))


if __name__ == "__main__":
    main()
