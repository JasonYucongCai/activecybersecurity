#!/usr/bin/env python3
"""
Standard Check — Tool 4/5: Security Posture
===========================================
Standalone script: Windows Defender status + firewall profiles via
PowerShell. Prints JSON.

Run it as its own process:
    python standard_check/tools/security_posture.py
"""

from __future__ import annotations

import json
import platform
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def run() -> dict:
    layer = {"name": "Security Posture", "defender": {}, "firewall": []}
    if platform.system().lower() == "windows":
        try:
            r = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 "Get-MpComputerStatus|Select AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,AntispywareEnabled|ConvertTo-Json -Compress"],
                capture_output=True, text=True, timeout=15,
                encoding="utf-8", errors="replace")
            if r.returncode == 0 and r.stdout.strip():
                layer["defender"] = json.loads(r.stdout)
        except Exception:
            pass
        try:
            r = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 "Get-NetFirewallProfile|Select Name,Enabled,DefaultInboundAction,DefaultOutboundAction|ConvertTo-Json -Compress"],
                capture_output=True, text=True, timeout=15,
                encoding="utf-8", errors="replace")
            if r.returncode == 0:
                fw = json.loads(r.stdout)
                if isinstance(fw, dict):
                    fw = [fw]
                layer["firewall"] = fw
        except Exception:
            pass
    return layer


def main():
    sys.stdout.buffer.write(json.dumps(run(), ensure_ascii=True).encode("utf-8"))


if __name__ == "__main__":
    main()
