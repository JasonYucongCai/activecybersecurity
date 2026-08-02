#!/usr/bin/env python3
"""
Advanced Check — Module 2/8: MITRE ATT&CK Mapper
================================================
Standalone script wrapping advanced_check/modules/mitre_mapper.
Prints JSON. Run as its own process:

    python advanced_check/tools/mitre_mapper.py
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
    from mitre_mapper import MITREMapper
    mm = MITREMapper()
    tf = [{"category": "process", "name": "powershell.exe",
           "cmdline": "powershell -enc SQBFAFgA", "flags": "suspicious_cmd"}]
    mr = mm.map_findings(tf)
    return {"name": "MITRE ATT&CK", "techniques": mr["total_unique_techniques"],
            "matches": mr["total_matches"], "status": "ok"}


def main():
    try:
        out = run()
    except Exception as e:
        out = {"name": "MITRE ATT&CK", "error": str(e), "status": "error"}
    sys.stdout.buffer.write(json.dumps(out, ensure_ascii=True).encode("utf-8"))


if __name__ == "__main__":
    main()
