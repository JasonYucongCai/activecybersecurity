#!/usr/bin/env python3
"""
Advanced Check — Module 5/8: PE Analyzer
=======================================
Standalone script wrapping advanced_check/modules/pe_analyzer.
Prints JSON. Run as its own process:

    python advanced_check/tools/pe_analyzer.py [path-to-exe]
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

DEFAULT_SAMPLE = r"C:\Windows\System32\notepad.exe"


def run(sample: str = "") -> dict:
    sample = sample or DEFAULT_SAMPLE
    if not Path(sample).exists():
        return {"name": "PE Analyzer", "note": f"{sample} not found",
                "status": "skipped"}
    from pe_analyzer import PEAnalyzer
    r = PEAnalyzer().analyze(sample)
    return {"name": "PE Analyzer", "sample": Path(sample).name,
            "risk": r.get("risk_score", 0), "entropy": r.get("max_entropy", 0),
            "status": "ok"}


def main():
    sample = sys.argv[1] if len(sys.argv) > 1 else ""
    try:
        out = run(sample)
    except Exception as e:
        out = {"name": "PE Analyzer", "error": str(e), "status": "error"}
    sys.stdout.buffer.write(json.dumps(out, ensure_ascii=True).encode("utf-8"))


if __name__ == "__main__":
    main()
