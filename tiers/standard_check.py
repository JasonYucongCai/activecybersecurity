"""
ActiveCyberDefense — Tier 1: Standard Check
============================================
5-layer hygiene scan. Two modes:
  run_once()          — single intensive check, returns full results
  start_monitoring()   — background loop, updates monitor_status.json
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

import psutil
import platform
import socket
import re

from tiers.database import (
    PROJECT_ROOT, SUSPICIOUS_NAMES, SUSPICIOUS_CMDS, TEMP_MARKERS,
    SENSITIVE_PORTS, COMMON_PORTS, ip_scope,
    save_monitor_status, get_monitor_status, _STOP_EVENTS,
    upsert_finding, update_system_state,
)

TIER_ID = "standard"
TIER_NAME = "Standard Check"


def run_once() -> dict:
    """Run a one-time intensive Standard Check (5 layers). Returns full results dict."""
    t0 = time.time()
    results = {
        "tier": TIER_NAME, "tier_id": TIER_ID,
        "started": datetime.now().isoformat(timespec="seconds"), "layers": [],
    }

    # ── Layer 1: System Baseline ──
    mem = psutil.virtual_memory()
    l1 = {
        "name": "System Baseline", "hostname": socket.gethostname(),
        "os": platform.platform(),
        "boot": datetime.fromtimestamp(psutil.boot_time()).strftime("%Y-%m-%d %H:%M"),
        "cpu_cores": psutil.cpu_count(logical=True),
        "ram_gb": round(mem.total / (1024**3), 1),
        "ram_pct": mem.percent,
        "processes": len(list(psutil.process_iter())),
        "disks": [],
    }
    for part in psutil.disk_partitions(all=False):
        try:
            u = psutil.disk_usage(part.mountpoint)
            l1["disks"].append({
                "device": part.device, "total_gb": round(u.total / (1024**3)),
                "free_gb": round(u.free / (1024**3)), "pct": u.percent,
            })
        except Exception:
            pass
    results["layers"].append(l1)

    # ── Layer 2: Process Review ──
    l2 = {"name": "Process Review", "total": 0, "flagged": 0, "details": []}
    for proc in psutil.process_iter(["pid", "ppid", "name", "username", "exe", "cmdline", "memory_percent"]):
        try:
            info = proc.info
            name = (info.get("name") or "").lower()
            exe = info.get("exe") or ""
            cmd = " ".join(info.get("cmdline") or [])
            hay = f"{name} {exe} {cmd}".lower()
            fl = []
            if name in SUSPICIOUS_NAMES:
                fl.append("dual_use_tool")
            if any(re.search(p, hay) for p in SUSPICIOUS_CMDS):
                fl.append("suspicious_cmd")
            if any(m in exe.lower() for m in TEMP_MARKERS):
                fl.append("from_temp")
            l2["total"] += 1
            if fl:
                l2["flagged"] += 1
                l2["details"].append({
                    "pid": info["pid"], "ppid": info.get("ppid"),
                    "name": info["name"], "user": info.get("username"),
                    "exe": exe, "cmd": cmd[:200],
                    "mem_pct": round(info.get("memory_percent") or 0, 2),
                    "flags": fl,
                })
        except Exception:
            pass
    results["layers"].append(l2)

    # ── Layer 3: Network Connections ──
    l3 = {"name": "Network Connections", "total": 0, "flagged": 0, "details": []}
    for conn in psutil.net_connections(kind="inet"):
        try:
            ra, la = conn.raddr, conn.laddr
            rip = getattr(ra, "ip", None) if ra else None
            rp = getattr(ra, "port", None) if ra else None
            lip = getattr(la, "ip", None) if la else None
            lp = getattr(la, "port", None) if la else None
            st = str(conn.status)
            fl = []
            if st == "LISTEN" and lp in SENSITIVE_PORTS:
                fl.append("sensitive_port")
            if rip and ip_scope(rip) == "public":
                fl.append("public_endpoint")
            if rp and rp not in COMMON_PORTS and ip_scope(rip) == "public":
                fl.append("unusual_port")
            l3["total"] += 1
            if fl:
                l3["flagged"] += 1
                proc_name = ""
                if conn.pid:
                    try:
                        proc_name = psutil.Process(conn.pid).name()
                    except Exception:
                        pass
                l3["details"].append({
                    "status": st,
                    "local": f"{lip}:{lp}",
                    "remote": f"{rip}:{rp}" if rip else "—",
                    "scope": ip_scope(rip) if rip else "—",
                    "process": proc_name, "flags": fl,
                })
        except Exception:
            pass
    results["layers"].append(l3)

    # ── Layer 4: Security Posture ──
    l4 = {"name": "Security Posture", "defender": {}, "firewall": []}
    if platform.system().lower() == "windows":
        try:
            r = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 "Get-MpComputerStatus|Select AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,AntispywareEnabled|ConvertTo-Json -Compress"],
                capture_output=True, text=True, timeout=15)
            if r.returncode == 0 and r.stdout.strip():
                l4["defender"] = json.loads(r.stdout)
        except Exception:
            pass
        try:
            r = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 "Get-NetFirewallProfile|Select Name,Enabled,DefaultInboundAction,DefaultOutboundAction|ConvertTo-Json -Compress"],
                capture_output=True, text=True, timeout=15)
            if r.returncode == 0:
                fw = json.loads(r.stdout)
                if isinstance(fw, dict):
                    fw = [fw]
                l4["firewall"] = fw
        except Exception:
            pass
    results["layers"].append(l4)

    # ── Layer 5: Persistence ──
    l5 = {"name": "Persistence", "run_keys": []}
    if platform.system().lower() == "windows":
        import winreg
        for hive, key_path, label in [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU Run"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU RunOnce"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM RunOnce"),
        ]:
            try:
                with winreg.OpenKey(hive, key_path) as key:
                    i = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(key, i)
                            l5["run_keys"].append({
                                "source": label, "name": name,
                                "command": str(value)[:300],
                            })
                            i += 1
                        except OSError:
                            break
            except OSError:
                pass
    results["layers"].append(l5)

    results["elapsed"] = round(time.time() - t0, 2)
    results["total_flags"] = l2["flagged"] + l3["flagged"]

    # ── Write to shared database ──
    try:
        update_system_state({
            "hostname": l1["hostname"], "os": l1["os"], "boot": l1["boot"],
            "cpu_cores": l1["cpu_cores"], "ram_gb": l1["ram_gb"], "ram_pct": l1["ram_pct"],
            "processes": l1["processes"], "disks": l1.get("disks", []),
        })
        for d in l2.get("details", []):
            upsert_finding("standard", "process", f"pid:{d['pid']}", flag_level=1,
                          flags=d.get("flags", []), detail={"name": d.get("name", "?"), "exe": d.get("exe", ""), "cmd": d.get("cmd", "")[:200]})
        for d in l3.get("details", []):
            key = d.get("remote", "0.0.0.0:0").split(":")[0] if ":" in d.get("remote", "") else d.get("remote", "unknown")
            upsert_finding("standard", "network", f"conn:{key}", flag_level=1,
                          flags=d.get("flags", []), detail={"status": d.get("status", ""), "remote": d.get("remote", ""), "process": d.get("process", "")})
        for rk in l5.get("run_keys", []):
            upsert_finding("standard", "persistence", f"run:{rk.get('source','')}:{rk.get('name','')}", flag_level=1,
                          detail={"source": rk.get("source", ""), "name": rk.get("name", ""), "command": rk.get("command", "")[:200]})
    except Exception:
        pass

    return results


def start_monitoring(interval_seconds: int = 60) -> threading.Thread:
    """Start continuous background monitoring for Tier 1."""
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
                save_monitor_status(TIER_ID, "continuous", {
                    "cycle": cycle, "elapsed": results["elapsed"],
                    "flags": results["total_flags"],
                    "hostname": results["layers"][0].get("hostname", "?"),
                    "ram_pct": results["layers"][0].get("ram_pct", 0),
                    "processes": results["layers"][0].get("processes", 0),
                })
            except Exception:
                pass
            stop_flag.wait(interval_seconds)

    t = threading.Thread(target=_loop, daemon=True, name=f"acd-standard-monitor")
    t.start()
    save_monitor_status(TIER_ID, "continuous", {"status": "started"})
    return t


def stop_monitoring():
    """Signal monitoring to stop. Thread exits on next cycle."""
    if TIER_ID in _STOP_EVENTS:
        _STOP_EVENTS[TIER_ID].set()
        del _STOP_EVENTS[TIER_ID]
    save_monitor_status(TIER_ID, "idle", None)


# ── Direct run ────────────────────────────────────────────────
if __name__ == "__main__":
    print(f"=== {TIER_NAME} — run_once() ===\n")
    r = run_once()
    print(f"Elapsed: {r['elapsed']}s")
    print(f"Flags:   {r['total_flags']}")
    print(f"Layers:  {len(r['layers'])}")
    for layer in r["layers"]:
        print(f"  {layer['name']}: {layer.get('total', layer.get('hostname', '?'))}")
