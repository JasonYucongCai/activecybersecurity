#!/usr/bin/env python3
"""
Advanced Check — Deep Analysis of Confirmed Findings
====================================================
Standalone script: reads L2 (confirmed) findings from the DB, applies
PE analysis (process findings) + threat intel (network findings), and
upgrades them to L3 (escalated/confirmed).

    python advanced_check/tools/deep_analyze.py
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

MODULES = ROOT / "advanced_check" / "modules"
if str(MODULES) not in sys.path:
    sys.path.insert(0, str(MODULES))


def run() -> dict:
    from database import get_findings, upsert_finding

    summary = {"processed": 0, "escalated": 0, "analyzed": 0, "errors": []}
    for finding in get_findings(status="confirmed"):
        cat = finding["category"]
        key = finding["key"]
        detail = finding.get("tier_results", {}).get("standard", {}).get("detail", {})
        escalated = False

        # Process: PE analysis if the exe exists
        exe_path = detail.get("exe", "")
        if cat == "process" and exe_path and os.path.exists(exe_path):
            try:
                from pe_analyzer import PEAnalyzer
                pr = PEAnalyzer().analyze(exe_path)
                risk = pr.get("risk_score", 0)
                if risk > 0.3:
                    upsert_finding("advanced", cat, key, flag_level=3, status="escalated",
                                   severity="critical" if risk > 0.6 else "high",
                                   detail={"pe_risk": risk, "entropy": pr.get("max_entropy", 0)},
                                   mitre_techniques=["T1574.002", "T1055"])
                    escalated = True
            except Exception as e:
                summary["errors"].append(str(e)[:100])

        # Network: threat intel enrich
        if cat == "network" and "remote" in detail:
            ip = detail.get("remote", "").split(":")[0]
            if ip and "." in ip:
                try:
                    from threat_intel import ThreatIntelAggregator
                    ti = ThreatIntelAggregator()
                    enriched = ti.enrich_ip(ip)
                    if enriched.get("risk_level", "LOW") in ("HIGH", "CRITICAL"):
                        upsert_finding("advanced", cat, key, flag_level=3, status="escalated",
                                       severity=enriched["risk_level"].lower(),
                                       detail={"threat_score": enriched.get("aggregate_threat_score", 0)})
                        escalated = True
                except Exception as e:
                    summary["errors"].append(str(e)[:100])

        # Default: mark analyzed
        if not escalated:
            upsert_finding("advanced", cat, key, flag_level=3, status="confirmed",
                           severity=finding.get("severity", "medium"),
                           detail={"deep_analyzed": True})
            summary["analyzed"] += 1
        else:
            summary["escalated"] += 1
        summary["processed"] += 1

    return {"name": "Deep Analysis", "status": "ok", **summary}


def main():
    try:
        out = run()
    except Exception as e:
        out = {"name": "Deep Analysis", "error": str(e), "status": "error"}
    sys.stdout.buffer.write(json.dumps(out, ensure_ascii=True).encode("utf-8"))


if __name__ == "__main__":
    main()
