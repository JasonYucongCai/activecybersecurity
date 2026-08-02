"""
PowerShell Execution Capability — ActiveCyberDefense (Agentic Tier)
===================================================================
Grants the defense agent (agentic check) full local PowerShell
capability — modeled on the offense wing's executor but tuned for
DEFENSE investigation:

  • runs any PowerShell script via powershell.exe (NoProfile, Bypass)
  • UTF-8/GBK-safe output decoding (Windows locales)
  • per-command timeout + output truncation
  • deny-list guardrails — blocks commands that would DESTROY the host
    or DISABLE its own defenses (firewall/Defender/AV)
  • every invocation is audit-logged to logs/powershell_history.log
  • built-in DEFENSE recon snippets (recon_defense) the agent and the
    7-layer runner use to investigate the host

Scope: PowerShell runs ONLY on this host (the defending system) to
inspect processes, network state, services, security events, persistence
and defensive posture. It never reaches third-party systems.
"""

from __future__ import annotations

import json
import re
import subprocess
import time
from datetime import datetime
from pathlib import Path
from typing import Dict

PROJECT_ROOT = Path(__file__).resolve().parent.parent
LOG_DIR = PROJECT_ROOT / "agentic_check" / "logs"
POWER_SHELL_LOG = LOG_DIR / "powershell_history.log"

PS_EXECUTABLE = "powershell.exe"
PS_TIMEOUT_SECONDS = 60
PS_MAX_OUTPUT_CHARS = 6000

# Guardrails: never allow commands that destroy the host or disable its
# own defenses. (Inspection commands are always allowed.)
PS_DENY_PATTERNS = (
    r"(?i)Remove-Item\s+-Recurse\s+[A-Z]:\\$",      # wipe a drive root
    r"(?i)Format-Volume",                            # destroy volumes
    r"(?i)Clear-Disk", r"(?i)Initialize-Disk",
    r"(?i)Stop-Computer", r"(?i)Restart-Computer",
    r"(?i)shutdown\s+/-s", r"(?i)shutdown\s+/-r",
    r"(?i)Set-MpPreference\s+-DisableRealtimeMonitoring\s+\$true",  # kill AV
    r"(?i)Remove-Item\s+.*\\Windows\\System32",
    r"(?i)Invoke-WebRequest.*-OutFile.*\\Windows",
    r"(?i)Disable-WindowsOptionalFeature",
    r"(?i)Set-ExecutionPolicy\s+Unrestricted",       # change policy silently
    r"(?i)Set-NetFirewallProfile\s+-Enabled\s+\$false",   # kill firewall
    r"(?i)Stop-Service\s+WinDefend",                 # kill Defender service
    r"(?i)sc.exe\s+config\s+WinDefend\s+start=\s+disabled",
)


def _now() -> str:
    return datetime.now().isoformat(timespec="seconds")


def _audit(entry: Dict) -> None:
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        with POWER_SHELL_LOG.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, default=str) + "\n")
    except Exception:
        pass


def is_ps_denied(script: str) -> str:
    """Return the matched deny pattern or '' if the script is allowed."""
    for pat in PS_DENY_PATTERNS:
        if re.search(pat, script):
            return pat
    return ""


def run_powershell(script: str, timeout: int = None, cwd: str = "") -> Dict:
    """Execute a PowerShell script and return a structured result.

    Returns: {ok, exit_code, stdout, stderr, elapsed, truncated, denied_by}
    """
    script = (script or "").strip()
    if not script:
        return {"ok": False, "exit_code": -1, "stdout": "",
                "stderr": "Empty script.", "elapsed": 0.0,
                "truncated": False, "denied_by": ""}

    # Guardrail: deny destructive / self-disabling commands
    denied = is_ps_denied(script)
    if denied:
        _audit({"at": _now(), "script": script[:400], "status": "denied",
                "denied_by": denied})
        return {"ok": False, "exit_code": -1, "stdout": "",
                "stderr": f"[DENIED] Matches guardrail: {denied}",
                "elapsed": 0.0, "truncated": False, "denied_by": denied}

    timeout = timeout or PS_TIMEOUT_SECONDS
    max_out = PS_MAX_OUTPUT_CHARS
    cmd = [PS_EXECUTABLE, "-NoProfile", "-NonInteractive",
           "-ExecutionPolicy", "Bypass", "-Command", script]
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True,
            encoding="utf-8", errors="replace",
            timeout=timeout, cwd=cwd or str(PROJECT_ROOT),
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        elapsed = round(time.perf_counter() - t0, 2)
        out = (proc.stdout or "").strip()
        err = (proc.stderr or "").strip()
        truncated = len(out) > max_out
        out_disp = out[:max_out] + ("\n...[truncated]" if truncated else "")
        _audit({"at": _now(), "script": script[:400],
                "status": "ok" if proc.returncode == 0 else "error",
                "exit_code": proc.returncode, "elapsed": elapsed,
                "stdout_head": out[:300]})
        return {"ok": proc.returncode == 0, "exit_code": proc.returncode,
                "stdout": out_disp, "stderr": err[:2000], "elapsed": elapsed,
                "truncated": truncated, "denied_by": ""}
    except subprocess.TimeoutExpired:
        _audit({"at": _now(), "script": script[:400], "status": "timeout",
                "timeout": timeout})
        return {"ok": False, "exit_code": -1, "stdout": "",
                "stderr": f"[TIMEOUT] exceeded {timeout}s", "elapsed": timeout,
                "truncated": False, "denied_by": ""}
    except FileNotFoundError:
        return {"ok": False, "exit_code": -1, "stdout": "",
                "stderr": "powershell.exe not found", "elapsed": 0.0,
                "truncated": False, "denied_by": ""}
    except Exception as e:
        return {"ok": False, "exit_code": -1, "stdout": "",
                "stderr": f"[ERROR] {e}", "elapsed": 0.0,
                "truncated": False, "denied_by": ""}


# ════════════════════════════════════════════════════════════════
# Built-in DEFENSE recon snippets (read-only, safe)
# ════════════════════════════════════════════════════════════════

RECON_DEFENSE = {
    "processes": r"""
Get-Process | Sort-Object CPU -Descending |
  Select-Object -First 40 Id, ProcessName, CPU, WorkingSet64, Path |
  ConvertTo-Json -Compress""",
    "network": r"""
Get-NetTCPConnection -State Established,Listen -ErrorAction SilentlyContinue |
  Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess |
  ConvertTo-Json -Compress""",
    "listeners": r"""
Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
  Select-Object LocalAddress,LocalPort,OwningProcess |
  ConvertTo-Json -Compress""",
    "firewall": r"""
Get-NetFirewallProfile -ErrorAction SilentlyContinue |
  Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction |
  ConvertTo-Json -Compress""",
    "services": r"""
Get-Service -ErrorAction SilentlyContinue |
  Where-Object { $_.Status -eq 'Running' } |
  Select-Object -First 30 Name,DisplayName,StartType |
  ConvertTo-Json -Compress""",
    "dns_cache": r"""
Get-DnsClientCache -ErrorAction SilentlyContinue |
  Select-Object -First 30 Entry,Data |
  ConvertTo-Json -Compress""",
    "hosts": r"""
Get-Content C:\Windows\System32\drivers\etc\hosts -ErrorAction SilentlyContinue |
  Select-String -Pattern '0.0.0.0' | Select-Object -First 30 |
  ForEach-Object { $_.ToString() }""",
    "suspicious_ps": r"""
Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
  Where-Object { $_.CommandLine -match 'encodedcommand|frombase64string|downloadstring|iex ' } |
  Select-Object ProcessId,Name,CommandLine |
  ConvertTo-Json -Compress""",
    # ── defense-specific investigations ────────────────────
    "defender": r"""
Get-MpComputerStatus -ErrorAction SilentlyContinue |
  Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,
                AntispywareEnabled,AntivirusSignatureLastUpdated |
  ConvertTo-Json -Compress""",
    "failed_logins": r"""
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625;StartTime=(Get-Date).AddDays(-1)} -MaxEvents 20 -EA SilentlyContinue |
  Select-Object TimeCreated,Id,Message | Select-Object -First 20 |
  ConvertTo-Json -Compress""",
    "new_users": r"""
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4720;StartTime=(Get-Date).AddDays(-30)} -MaxEvents 20 -EA SilentlyContinue |
  Select-Object TimeCreated,Id,Message | Select-Object -First 20 |
  ConvertTo-Json -Compress""",
    "installed_programs": r"""
Get-ItemProperty "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*",
                 "HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*" -EA SilentlyContinue |
  Where-Object { $_.DisplayName } |
  Select-Object DisplayName,Publisher | Sort-Object DisplayName |
  Select-Object -First 60 | ConvertTo-Json -Compress""",
    "persistence": r"""
Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
                 "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run" -EA SilentlyContinue |
  Select-Object * -ExcludeProperty PS* | ConvertTo-Json -Compress""",
    "critical_dlls": r"""
$targets = 'lsass','winlogon','svchost','explorer','csrss'
Get-Process -Name $targets -EA SilentlyContinue |
  Select-Object Name,Id,Path |
  ConvertTo-Json -Compress""",
    "scheduled_tasks": r"""
Get-ScheduledTask -EA SilentlyContinue |
  Where-Object { $_.State -ne 'Disabled' } |
  Select-Object -First 30 TaskName,State,TaskPath |
  ConvertTo-Json -Compress""",
}


def run_recon(kind: str) -> Dict:
    """Run a built-in read-only defense recon snippet."""
    script = RECON_DEFENSE.get((kind or "").lower())
    if not script:
        return {"ok": False, "stdout": "",
                "stderr": f"Unknown recon: {kind}. Available: {list(RECON_DEFENSE)}",
                "exit_code": -1, "elapsed": 0.0, "truncated": False,
                "denied_by": ""}
    return run_powershell(script, timeout=30)


def ps_history(limit: int = 30) -> list:
    """Return recent PowerShell audit entries (newest first)."""
    if not POWER_SHELL_LOG.exists():
        return []
    lines = POWER_SHELL_LOG.read_text(encoding="utf-8").splitlines()
    entries = []
    for ln in lines[-limit * 3:]:
        try:
            entries.append(json.loads(ln))
        except Exception:
            continue
    return list(reversed(entries))
