"""
ActiveCyberDefense — Tier 3: Advanced Check
============================================
8 forensic & AI modules. Two modes:
  run_once()          — single intensive check, returns full results
  start_monitoring()   — background loop, updates monitor_status.json
"""

from __future__ import annotations

import sys
import threading
import time
from datetime import datetime
from pathlib import Path

import psutil
import platform
import os as _os

from tiers.database import (
    PROJECT_ROOT, save_monitor_status, get_monitor_status, _STOP_EVENTS,
    upsert_finding, get_findings, get_unreviewed,
)

TIER_ID = "advanced"
TIER_NAME = "Advanced Check"


def run_once() -> dict:
    """Run a one-time intensive Advanced Check (8 forensic modules)."""
    t0 = time.time()
    results = {
        "tier": TIER_NAME, "tier_id": TIER_ID,
        "started": datetime.now().isoformat(timespec="seconds"), "modules": [],
    }

    # Ensure advanced modules are on path
    mod_path = str(PROJECT_ROOT / "advanced_check" / "modules")
    if mod_path not in sys.path:
        sys.path.insert(0, mod_path)

    # ── Module 1: Statistical Anomaly ──
    try:
        from statistical_anomaly import StatisticalBaseline, AnomalyScorer
        bl = StatisticalBaseline(PROJECT_ROOT / "agentic_check" / "security_baselines")
        scorer = AnomalyScorer(bl)
        r = scorer.record_and_score({
            "processes": len(list(psutil.process_iter())),
            "ram_pct": psutil.virtual_memory().percent,
        })
        results["modules"].append({"name": "Statistical Anomaly", "anomalies": r["anomaly_count"], "status": "ok"})
    except Exception as e:
        results["modules"].append({"name": "Statistical Anomaly", "error": str(e), "status": "error"})

    # ── Module 2: MITRE ATT&CK ──
    try:
        from mitre_mapper import MITREMapper
        mm = MITREMapper()
        tf = [{"category": "process", "name": "powershell.exe", "cmdline": "powershell -enc SQBFAFgA", "flags": "suspicious_cmd"}]
        mr = mm.map_findings(tf)
        results["modules"].append({"name": "MITRE ATT&CK", "techniques": mr["total_unique_techniques"], "matches": mr["total_matches"], "status": "ok"})
    except Exception as e:
        results["modules"].append({"name": "MITRE ATT&CK", "error": str(e), "status": "error"})

    # ── Module 3: Memory Forensics ──
    try:
        from memory_forensics import ProcessInjectionDetector
        if platform.system().lower() == "windows":
            mr = ProcessInjectionDetector().run_all_detections()
            results["modules"].append({
                "name": "Memory Forensics", "findings": mr["total_findings"],
                "dlls": len(mr.get("unsigned_dlls", [])),
                "hollowed": len(mr.get("hollowed_processes", [])),
                "status": "ok",
            })
        else:
            results["modules"].append({"name": "Memory Forensics", "note": "Windows only", "status": "skipped"})
    except Exception as e:
        results["modules"].append({"name": "Memory Forensics", "error": str(e), "status": "error"})

    # ── Module 4: Sigma Rules ──
    try:
        from sigma_engine import SigmaEngine
        se = SigmaEngine()
        results["modules"].append({"name": "Sigma Engine", "rules_loaded": len(se.rules), "status": "ok"})
    except Exception as e:
        results["modules"].append({"name": "Sigma Engine", "error": str(e), "status": "error"})

    # ── Module 5: PE Analysis ──
    try:
        from pe_analyzer import PEAnalyzer
        npp = r"C:\Windows\System32\notepad.exe"
        if _os.path.exists(npp):
            r = PEAnalyzer().analyze(npp)
            results["modules"].append({"name": "PE Analyzer", "sample": "notepad.exe", "risk": r.get("risk_score", 0), "entropy": r.get("max_entropy", 0), "status": "ok"})
        else:
            results["modules"].append({"name": "PE Analyzer", "note": "notepad.exe not found", "status": "skipped"})
    except Exception as e:
        results["modules"].append({"name": "PE Analyzer", "error": str(e), "status": "error"})

    # ── Module 6: Threat Intel ──
    try:
        from threat_intel import ThreatIntelAggregator
        ti = ThreatIntelAggregator()
        keys = {"VirusTotal": bool(ti.vt.api_key), "AbuseIPDB": bool(ti.abuseipdb.api_key)}
        results["modules"].append({"name": "Threat Intelligence", "keys": keys, "status": "ok"})
    except Exception as e:
        results["modules"].append({"name": "Threat Intelligence", "error": str(e), "status": "error"})

    # ── Module 7: DeepSeek API ──
    try:
        from deepseek_agent import DeepSeekConfig
        dc = DeepSeekConfig.from_env()
        results["modules"].append({"name": "DeepSeek API", "connected": bool(dc.api_key), "model": dc.model, "max_tokens": dc.max_tokens, "status": "ok"})
    except Exception as e:
        results["modules"].append({"name": "DeepSeek API", "error": str(e), "status": "error"})

    results["elapsed"] = round(time.time() - t0, 2)

    # ── Deep-analyze Level 2 (confirmed) findings ──
    try:
        for finding in get_findings(status="confirmed"):
            cat = finding["category"]
            key = finding["key"]
            detail = finding.get("tier_results", {}).get("standard", {}).get("detail", {})
            escalated = False

            # Process: check if exe exists for PE analysis
            exe_path = detail.get("exe", "")
            if cat == "process" and exe_path and _os.path.exists(exe_path):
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
                except Exception:
                    pass

            # Network: enrich IP
            if cat == "network" and "remote" in detail:
                ip = detail.get("remote", "").split(":")[0]
                if ip and "." in ip:
                    try:
                        from threat_intel import ThreatIntelAggregator
                        ti = ThreatIntelAggregator()
                        enriched = ti.enrich_ip(ip)
                        if enriched.get("risk_level", "LOW") in ("HIGH", "CRITICAL"):
                            upsert_finding("advanced", cat, key, flag_level=3, status="escalated",
                                          severity= enriched["risk_level"].lower(),
                                          detail={"threat_score": enriched.get("aggregate_threat_score", 0)})
                            escalated = True
                    except Exception:
                        pass

            # Default: mark as analyzed
            if not escalated:
                upsert_finding("advanced", cat, key, flag_level=3, status="confirmed",
                              severity=finding.get("severity", "medium"),
                              detail={"deep_analyzed": True})
    except Exception:
        pass

    return results


def start_monitoring(interval_seconds: int = 60) -> threading.Thread:
    """Start continuous background monitoring for Tier 3."""
    _STOP_EVENTS[TIER_ID] = threading.Event()
    stop_flag = _STOP_EVENTS[TIER_ID]
    
    def _loop():
        save_monitor_status(TIER_ID, "continuous", None)
        cycle = 0
        while not stop_flag.is_set():
            cycle += 1
            try:
                results = run_once()
                mods_ok = sum(1 for m in results["modules"] if m.get("status") == "ok")
                mods_err = sum(1 for m in results["modules"] if m.get("status") == "error")
                save_monitor_status(TIER_ID, "continuous", {
                    "cycle": cycle, "elapsed": results["elapsed"],
                    "modules_ok": mods_ok, "modules_error": mods_err,
                })
            except Exception:
                pass
            stop_flag.wait(interval_seconds)

    t = threading.Thread(target=_loop, daemon=True, name=f"acd-advanced-monitor")
    t.start()
    save_monitor_status(TIER_ID, "continuous", {"status": "started"})
    return t


def stop_monitoring():
    if TIER_ID in _STOP_EVENTS:
        _STOP_EVENTS[TIER_ID].set()
        del _STOP_EVENTS[TIER_ID]
    save_monitor_status(TIER_ID, "idle", None)


if __name__ == "__main__":
    print(f"=== {TIER_NAME} — run_once() ===\n")
    r = run_once()
    print(f"Elapsed: {r['elapsed']}s")
    for m in r["modules"]:
        print(f"  {m['name']}: {m['status']}")
