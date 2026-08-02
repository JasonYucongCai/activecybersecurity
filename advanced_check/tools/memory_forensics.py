#!/usr/bin/env python3
"""
Advanced Check — Module 3/8: Memory Forensics
============================================
Standalone script wrapping advanced_check/modules/memory_forensics.
Prints JSON. Run as its own process:

    python advanced_check/tools/memory_forensics.py
"""

from __future__ import annotations

import json
import platform
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

MODULES = ROOT / "advanced_check" / "modules"
if str(MODULES) not in sys.path:
    sys.path.insert(0, str(MODULES))


def run() -> dict:
    if platform.system().lower() != "windows":
        return {"name": "Memory Forensics", "note": "Windows only", "status": "skipped"}
    from memory_forensics import ProcessInjectionDetector
    mr = ProcessInjectionDetector().run_all_detections()
    return {"name": "Memory Forensics",
            "findings": mr.get("total_findings", 0),
            "dlls": len(mr.get("unsigned_dlls", [])),
            "hollowed": len(mr.get("hollowed_processes", [])),
            "status": "ok"}


def main():
    try:
        out = run()
    except Exception as e:
        out = {"name": "Memory Forensics", "error": str(e), "status": "error"}
    sys.stdout.buffer.write(json.dumps(out, ensure_ascii=True).encode("utf-8"))


if __name__ == "__main__":
    main()
