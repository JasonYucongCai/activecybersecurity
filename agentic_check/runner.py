"""
ActiveCyberDefense — Tier 2: Agentic Check Runner
==================================================
Extended 7-layer audit + LLM-powered review. This is the Tier-2 runner
(the "agentic tier" of the IPP architecture). Two modes:
  run_once()          — single intensive check, returns full results
  start_monitoring()  — background loop, updates monitor_status in DB

Uses the decentralized database (own process) and the standard_check
package (own processes per tool).
"""

from __future__ import annotations

import json
import threading
import time
from datetime import datetime

import psutil
import platform

from database import (
    PROJECT_ROOT, save_monitor_status, get_monitor_status,
    upsert_finding, get_unreviewed, get_findings_by_tier,
)
from standard_check import run_once as run_standard_once

TIER_ID = "agentic"
TIER_NAME = "Agentic Check"

# local stop events (in-process monitor loop)
_STOP_EVENTS: dict = {}


def run_once() -> dict:
    """Run a one-time intensive Agentic Check (extended layers).

    Starts with the Standard Check layers, then adds:
    - DLL integrity in critical processes
    - Security event log analysis
    - Installed programs audit
    """
    t0 = time.time()
    # Inherit Standard Check layers
    base = run_standard_once()
    base["tier"] = TIER_NAME
    base["tier_id"] = TIER_ID
    base["started"] = datetime.now().isoformat(timespec="seconds")

    # ── Layer 6: Critical Process DLLs ──
    l6 = {"name": "Critical Process DLLs", "processes": []}
    for pname in ["lsass", "winlogon", "svchost", "explorer", "csrss"]:
        try:
            procs = list(psutil.process_iter(["name", "pid"]))
            proc = next((p for p in procs if p.info.get("name", "").lower() == f"{pname}.exe"), None)
            l6["processes"].append({
                "name": pname,
                "pid": proc.info["pid"] if proc else None,
                "found": proc is not None,
            })
        except Exception:
            l6["processes"].append({"name": pname, "found": False})
    base["layers"].append(l6)

    # ── Layer 7: Security Events (via defense PowerShell) ──
    l7 = {"name": "Security Events", "failed_logins_24h": 0, "new_users_30d": 0,
          "failed_login_samples": [], "new_user_samples": []}
    if platform.system().lower() == "windows":
        from agentic_check.powershell import run_powershell
        try:
            r = run_powershell(
                "Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625;"
                "StartTime=(Get-Date).AddDays(-1)} -MaxEvents 100 -EA SilentlyContinue"
                "|Measure-Object|Select -Expand Count", timeout=30)
            if r.get("ok") and r.get("stdout"):
                l7["failed_logins_24h"] = int(r["stdout"].strip() or 0)
        except Exception:
            pass
        try:
            r = run_powershell(
                "Get-WinEvent -FilterHashtable @{LogName='Security';Id=4720;"
                "StartTime=(Get-Date).AddDays(-30)} -MaxEvents 100 -EA SilentlyContinue"
                "|Measure-Object|Select -Expand Count", timeout=30)
            if r.get("ok") and r.get("stdout"):
                l7["new_users_30d"] = int(r["stdout"].strip() or 0)
        except Exception:
            pass
    base["layers"].append(l7)

    # ── Layer 8: Installed Programs (via defense PowerShell) ──
    l8 = {"name": "Installed Programs Audit", "count": 0, "categories": {}}
    if platform.system().lower() == "windows":
        from agentic_check.powershell import run_powershell
        try:
            r = run_powershell(
                'Get-ItemProperty "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*",'
                '"HKLM:\\Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*"'
                "|Where-Object{$_.DisplayName}|Select DisplayName,Publisher"
                "|Sort DisplayName|ConvertTo-Json -Compress", timeout=60)
            if r.get("ok") and r.get("stdout"):
                programs = json.loads(r["stdout"])
                if isinstance(programs, dict):
                    programs = [programs]
                l8["count"] = len(programs)
                cats = {"Security": 0, "Development": 0, "Engineering": 0,
                        "Office": 0, "Communication": 0, "Cloud": 0}
                for p in programs:
                    n = (p.get("DisplayName", "") + " " + p.get("Publisher", "")).lower()
                    if any(w in n for w in ["kaspersky", "defender", "antivirus", "firewall", "vpn"]):
                        cats["Security"] += 1
                    if any(w in n for w in ["python", "visual studio", "code", "git", "node", "docker", "jetbrains"]):
                        cats["Development"] += 1
                    if any(w in n for w in ["ansys", "autocad", "matlab", "nvidia", "cuda", "motor"]):
                        cats["Engineering"] += 1
                    if any(w in n for w in ["office", "wps", "365", "texmaker", "adobe"]):
                        cats["Office"] += 1
                    if any(w in n for w in ["wechat", "tencent", "netease", "discord", "zoom", "teams", "slack"]):
                        cats["Communication"] += 1
                    if any(w in n for w in ["onedrive", "dropbox", "tresorit", "115", "cloud"]):
                        cats["Cloud"] += 1
                l8["categories"] = {k: v for k, v in cats.items() if v > 0}
        except Exception:
            pass
    base["layers"].append(l8)

    # ── Layer 9: PowerShell Deep Recon (defense snippets) ──
    l9 = {"name": "PowerShell Deep Recon", "snippets": {}}
    if platform.system().lower() == "windows":
        from agentic_check.powershell import run_recon
        for kind in ("suspicious_ps", "defender", "scheduled_tasks",
                     "persistence", "critical_dlls", "dns_cache"):
            try:
                r = run_recon(kind)
                l9["snippets"][kind] = {
                    "ok": r.get("ok", False),
                    "error": r.get("stderr", "")[:200] if not r.get("ok") else "",
                    "output": (r.get("stdout") or "")[:800],
                }
            except Exception as e:
                l9["snippets"][kind] = {"ok": False, "error": str(e)[:200]}
    base["layers"].append(l9)

    base["elapsed"] = round(time.time() - t0, 2)

    # ── LLM-Powered Review of Level-1 findings ──
    try:
        _llm_review_findings()
    except Exception:
        # Fallback to hardcoded rules if LLM unavailable
        _hardcoded_review_findings()

    return base


def _llm_review_findings():
    """Use the DeepSeek LLM to review Level-1 findings.

    The LLM reads each suspicious finding (process name, path, command line,
    network destination) and determines whether it's a legitimate false positive
    or a genuinely suspicious finding worth escalating.

    Uses the agentic_check LLMs infrastructure (codex_agent + LLMs/api).
    """
    import sys

    # Ensure agentic_check is on path for its config/codex imports
    agentic_root = str(PROJECT_ROOT / "agentic_check")
    if agentic_root not in sys.path:
        sys.path.insert(0, agentic_root)

    try:
        from LLMs.api import DeepSeekProvider
        provider = DeepSeekProvider()
    except Exception:
        raise  # Trigger fallback

    findings = get_unreviewed(flag_level=1)
    if not findings:
        return

    # Batch findings for efficiency (5 per LLM call)
    batch_size = 5
    for i in range(0, len(findings), batch_size):
        batch = findings[i:i + batch_size]

        # Build review prompt
        items = []
        for f in batch:
            detail = f.get("tier_results", {}).get("standard", {}).get("detail", {})
            items.append({
                "category": f["category"],
                "name": detail.get("name", f["key"]),
                "exe": detail.get("exe", ""),
                "cmd": detail.get("cmd", "")[:300],
                "remote": detail.get("remote", ""),
                "flags": f.get("tier_results", {}).get("standard", {}).get("flags", []),
            })

        prompt = f"""You are a cybersecurity triage analyst reviewing flagged findings from a Windows endpoint scan.

For each finding below, determine if it is a:
- **FALSE_POSITIVE**: clearly legitimate software or normal OS behavior
- **SUSPICIOUS**: genuinely concerning — needs deeper investigation

Consider:
1. Is this a known legitimate process? (antivirus, VPN, browser, IDE, Windows component)
2. Does the command line contain expected arguments for this software?
3. Is this a well-known cloud service IP? (Microsoft, Google, GitHub, AWS, CDN)
4. Could this be a dual-use tool being used legitimately?

Respond with ONLY a JSON array. Each element:
{{"index": 0, "status": "false_positive"|"confirmed", "severity": "low"|"medium"|"high", "reason": "one sentence explanation"}}

Findings to review:
{json.dumps(items, indent=2, default=str)}"""

        try:
            result = provider.create_completion(
                messages=[{"role": "user", "content": prompt}],
                temperature=0.2,
                max_tokens=2048,
            )
            text = result.choices[0].message.content if hasattr(result, 'choices') else ""
            # Parse JSON from response
            import re as _re
            json_match = _re.search(r'\[.*\]', text, _re.DOTALL)
            reviews = json.loads(json_match.group(0)) if json_match else []
        except Exception:
            reviews = []

        # Apply reviews
        for review in reviews:
            idx = review.get("index", 0)
            if idx < len(batch):
                f = batch[idx]
                upsert_finding(
                    "agentic", f["category"], f["key"],
                    flag_level=2,
                    status=review.get("status", "confirmed"),
                    severity=review.get("severity", "medium"),
                    detail={"llm_reviewed": True, "reason": review.get("reason", "")},
                )

        # Mark unreviewed items in batch
        reviewed_indices = {r.get("index") for r in reviews}
        for idx, f in enumerate(batch):
            if idx not in reviewed_indices:
                upsert_finding(
                    "agentic", f["category"], f["key"],
                    flag_level=2, status="confirmed",
                    severity=f.get("severity", "medium"),
                    detail={"llm_reviewed": True, "reason": "LLM returned no specific verdict — confirmed for escalation"},
                )

    # Mark any remaining unreviewed findings
    remaining = get_unreviewed(flag_level=1)
    for f in remaining:
        upsert_finding(
            "agentic", f["category"], f["key"],
            flag_level=2, status="confirmed",
            severity=f.get("severity", "medium"),
            detail={"reviewed": True, "reason": "Batch-reviewed by agentic tier"},
        )


def _hardcoded_review_findings():
    """Fallback: hardcoded false-positive pattern matching.

    Used when the LLM provider is unavailable (no API key, network error).
    """
    false_positive_patterns = [
        ("lsass.exe", "The LSASS process itself — not a credential dump tool"),
        ("avpui.exe", "Kaspersky AV tray — uses -hidden flag legitimately"),
        ("ksdeui.exe", "Kaspersky VPN — uses -hidden flag legitimately"),
        ("crashpad_handler.exe", "Chromium crash handler — not suspicious"),
        ("kaspersky", "Kaspersky security product — legitimate"),
        ("windows defender", "Microsoft Defender — legitimate"),
        ("widgetservice", "Microsoft Store Widget — unsigned but trusted"),
        ("codex.exe", "OpenAI Codex IDE — legitimate development tool"),
        ("code.exe", "VS Code — legitimate development tool"),
        ("python", "Python interpreter — legitimate"),
        ("node.exe", "Node.js — legitimate"),
        ("onedrive", "Microsoft OneDrive — legitimate"),
        ("tresorit", "Tresorit encrypted storage — legitimate"),
        ("expressvpn", "ExpressVPN — legitimate VPN client"),
    ]
    for finding in get_unreviewed(flag_level=1):
        detail = finding.get("tier_results", {}).get("standard", {}).get("detail", {})
        name = (detail.get("name", "") or finding.get("key", "")).lower()
        is_fp = False
        reason = ""
        for pattern, explanation in false_positive_patterns:
            if pattern in name:
                is_fp = True
                reason = explanation
                break
        if is_fp:
            upsert_finding("agentic", finding["category"], finding["key"],
                          flag_level=2, status="false_positive", severity="low",
                          detail={"reviewed": True, "reason": reason})
        else:
            upsert_finding("agentic", finding["category"], finding["key"],
                          flag_level=2, status="confirmed", severity=finding.get("severity", "medium"),
                          detail={"reviewed": True, "reason": "Reviewed by agentic tier"})


def start_monitoring(interval_seconds: int = 60) -> threading.Thread:
    """Start continuous background monitoring for Tier 2."""
    _STOP_EVENTS[TIER_ID] = threading.Event()
    stop_flag = _STOP_EVENTS[TIER_ID]

    def _loop():
        save_monitor_status(TIER_ID, "continuous", None)
        cycle = 0
        while not stop_flag.is_set():
            cycle += 1
            try:
                results = run_once()
                results["cycle"] = cycle
                evt_layer = results["layers"][6] if len(results["layers"]) > 6 else {}
                save_monitor_status(TIER_ID, "continuous", {
                    "cycle": cycle, "elapsed": results["elapsed"],
                    "flags": results.get("total_flags", 0),
                    "failed_logins": evt_layer.get("failed_logins_24h", 0),
                    "new_users": evt_layer.get("new_users_30d", 0),
                })
            except Exception:
                pass
            stop_flag.wait(interval_seconds)

    t = threading.Thread(target=_loop, daemon=True, name="acd-agentic-monitor")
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
    print(f"Flags:   {r.get('total_flags', '?')}")
