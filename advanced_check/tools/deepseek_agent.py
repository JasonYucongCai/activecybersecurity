#!/usr/bin/env python3
"""
Advanced Check — Module 7/8: DeepSeek API
=========================================
Standalone script wrapping advanced_check/modules/deepseek_agent.
Prints JSON (connection check). Run as its own process:

    python advanced_check/tools/deepseek_agent.py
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
    from deepseek_agent import DeepSeekConfig
    dc = DeepSeekConfig.from_env()
    return {"name": "DeepSeek API", "connected": bool(dc.api_key),
            "model": dc.model, "max_tokens": dc.max_tokens, "status": "ok"}


def main():
    try:
        out = run()
    except Exception as e:
        out = {"name": "DeepSeek API", "error": str(e), "status": "error"}
    sys.stdout.buffer.write(json.dumps(out, ensure_ascii=True).encode("utf-8"))


if __name__ == "__main__":
    main()
