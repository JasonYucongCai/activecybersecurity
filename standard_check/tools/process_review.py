#!/usr/bin/env python3
"""
Standard Check — Tool 2/5: Process Review
=========================================
Standalone script: flags processes (temp-path execution, suspicious
names, encoded PowerShell, dual-use tools). Prints JSON; writes L1
findings to the decentralized DB.

Run it as its own process:
    python standard_check/tools/process_review.py
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import psutil

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from database import SUSPICIOUS_NAMES, SUSPICIOUS_CMDS, TEMP_MARKERS


def run() -> dict:
    layer = {"name": "Process Review", "total": 0, "flagged": 0, "details": []}
    for proc in psutil.process_iter(["pid", "ppid", "name", "username", "exe",
                                     "cmdline", "memory_percent"]):
        try:
            info = proc.info
            name = (info.get("name") or "").lower()
            exe = info.get("exe") or ""
            cmd = " ".join(info.get("cmdline") or [])
            hay = f"{name} {exe} {cmd}".lower()
            fl = []
            if name in SUSPICIOUS_NAMES:
                fl.append("dual_use_tool")
            if any(re.search(p, hay) for p in SUSPICIOUS_CMDS):
                fl.append("suspicious_cmd")
            if any(m in exe.lower() for m in TEMP_MARKERS):
                fl.append("from_temp")
            layer["total"] += 1
            if fl:
                layer["flagged"] += 1
                layer["details"].append({
                    "pid": info["pid"], "ppid": info.get("ppid"),
                    "name": info["name"], "user": info.get("username"),
                    "exe": exe, "cmd": cmd[:200],
                    "mem_pct": round(info.get("memory_percent") or 0, 2),
                    "flags": fl,
                })
        except Exception:
            pass

    # write L1 findings to the decentralized DB
    try:
        from database import upsert_finding
        for d in layer["details"]:
            upsert_finding("standard", "process", f"pid:{d['pid']}", flag_level=1,
                           flags=d.get("flags", []),
                           detail={"name": d.get("name", "?"),
                                   "exe": d.get("exe", ""),
                                   "cmd": d.get("cmd", "")[:200]})
    except Exception:
        pass
    return layer


def main():
    sys.stdout.buffer.write(json.dumps(run(), ensure_ascii=True).encode("utf-8"))


if __name__ == "__main__":
    main()
