#!/usr/bin/env python3
"""
Advanced Check — Module 6/8: Threat Intelligence
===============================================
Standalone script wrapping advanced_check/modules/threat_intel.
Prints JSON (API key availability + optional IP enrichment).
Run as its own process:

    python advanced_check/tools/threat_intel.py [ip]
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


def run(ip: str = "") -> dict:
    from threat_intel import ThreatIntelAggregator
    ti = ThreatIntelAggregator()
    out = {"name": "Threat Intelligence",
           "keys": {"VirusTotal": bool(ti.vt.api_key),
                    "AbuseIPDB": bool(ti.abuseipdb.api_key)},
           "status": "ok"}
    if ip:
        enriched = ti.enrich_ip(ip)
        out["ip"] = ip
        out["risk_level"] = enriched.get("risk_level", "LOW")
        out["threat_score"] = enriched.get("aggregate_threat_score", 0)
    return out


def main():
    ip = sys.argv[1] if len(sys.argv) > 1 else ""
    try:
        out = run(ip)
    except Exception as e:
        out = {"name": "Threat Intelligence", "error": str(e), "status": "error"}
    sys.stdout.buffer.write(json.dumps(out, ensure_ascii=True).encode("utf-8"))


if __name__ == "__main__":
    main()
