#!/usr/bin/env python3
"""
Advanced Check — Module 4/8: Sigma Engine
========================================
Standalone script wrapping advanced_check/modules/sigma_engine.
Prints JSON. Run as its own process:

    python advanced_check/tools/sigma_engine.py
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
    from sigma_engine import SigmaEngine
    se = SigmaEngine()
    return {"name": "Sigma Engine", "rules_loaded": len(se.rules), "status": "ok"}


def main():
    try:
        out = run()
    except Exception as e:
        out = {"name": "Sigma Engine", "error": str(e), "status": "error"}
    sys.stdout.buffer.write(json.dumps(out, ensure_ascii=True).encode("utf-8"))


if __name__ == "__main__":
    main()
