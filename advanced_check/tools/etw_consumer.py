#!/usr/bin/env python3
"""
Advanced Check — Module 8/8: ETW Consumer
=========================================
Standalone script wrapping advanced_check/modules/etw_consumer.
Prints JSON. Run as its own process:

    python advanced_check/tools/etw_consumer.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

MODULES = ROOT / "advanced_check" / "modules"
if str(MODULES) not in sys.path:
    sys.path.insert(0, str(MODULES))


def run() -> dict:
    from etw_consumer import ETWConsumer, SysmonParser
    etw = ETWConsumer()
    sysmon = SysmonParser()
    return {"name": "ETW Consumer",
            "etw_available": getattr(etw, "available", True),
            "sysmon_events": getattr(sysmon, "event_count", 0),
            "status": "ok"}


def main():
    try:
        out = run()
    except Exception as e:
        out = {"name": "ETW Consumer", "error": str(e), "status": "error"}
    sys.stdout.buffer.write(json.dumps(out, ensure_ascii=True).encode("utf-8"))


if __name__ == "__main__":
    main()
