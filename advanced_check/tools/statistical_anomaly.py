#!/usr/bin/env python3
"""
Advanced Check — Module 1/8: Statistical Anomaly
================================================
Standalone script wrapping advanced_check/modules/statistical_anomaly.
Prints JSON. Run as its own process:

    python advanced_check/tools/statistical_anomaly.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import psutil

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

MODULES = ROOT / "advanced_check" / "modules"
if str(MODULES) not in sys.path:
    sys.path.insert(0, str(MODULES))


def run() -> dict:
    from statistical_anomaly import StatisticalBaseline, AnomalyScorer
    bl = StatisticalBaseline(ROOT / "agentic_check" / "security_baselines")
    scorer = AnomalyScorer(bl)
    r = scorer.record_and_score({
        "processes": len(list(psutil.process_iter())),
        "ram_pct": psutil.virtual_memory().percent,
    })
    return {"name": "Statistical Anomaly", "anomalies": r.get("anomaly_count", 0),
            "status": "ok"}


def main():
    try:
        out = run()
    except Exception as e:
        out = {"name": "Statistical Anomaly", "error": str(e), "status": "error"}
    sys.stdout.buffer.write(json.dumps(out, ensure_ascii=True).encode("utf-8"))


if __name__ == "__main__":
    main()
