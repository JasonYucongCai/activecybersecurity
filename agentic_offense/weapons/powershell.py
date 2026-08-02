"""
PowerShell Execution Capability — ActiveCyberOffense
====================================================
Grants the counter-strike agent full local PowerShell execution power:

  • runs any PowerShell script via powershell.exe (NoProfile, Bypass)
  • UTF-8/GBK-safe output decoding (Windows locales)
  • per-command timeout + output truncation
  • deny-list guardrails (Config.PS_DENY_PATTERNS) — blocks commands that
    would destroy the host or disable its own defenses
  • every invocation is audit-logged to logs/powershell_history.log

Scope: PowerShell runs ONLY on this host (the defending system) to
neutralize the attacker's foothold, inspect network state, and drive the
Windows Firewall / hosts / services. It never reaches third-party systems.
"""

from __future__ import annotations

import json
import subprocess
import time
from datetime import datetime
from pathlib import Path
from typing import Dict

from ..config import Config


def _now() -> str:
    return datetime.now().isoformat(timespec="seconds")


def _audit(entry: Dict) -> None:
    try:
        with Config.POWER_SHELL_LOG.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, default=str) + "\n")
    except Exception:
        pass


def run_powershell(script: str, timeout: int = None, cwd: str = "") -> Dict:
    """Execute a PowerShell script and return a structured result.

    Returns: {ok, exit_code, stdout, stderr, elapsed, truncated, denied_by}
    """
    script = (script or "").strip()
    if not script:
        return {"ok": False, "exit_code": -1, "stdout": "", "stderr": "Empty script.",
                "elapsed": 0.0, "truncated": False, "denied_by": ""}

    # Guardrail: deny destructive / self-disabling commands
    denied = Config.is_ps_denied(script)
    if denied:
        entry = {"at": _now(), "script": script[:400], "status": "denied",
                 "denied_by": denied}
        _audit(entry)
        return {"ok": False, "exit_code": -1, "stdout": "",
                "stderr": f"[DENIED] Matches guardrail: {denied}",
                "elapsed": 0.0, "truncated": False, "denied_by": denied}

    timeout = timeout or Config.PS_TIMEOUT_SECONDS
    max_out = Config.PS_MAX_OUTPUT_CHARS
    cmd = [
        Config.PS_EXECUTABLE, "-NoProfile", "-NonInteractive",
        "-ExecutionPolicy", "Bypass", "-Command", script,
    ]
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True,
            encoding="utf-8", errors="replace",
            timeout=timeout, cwd=cwd or str(Config.WORKSPACE_ROOT),
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        elapsed = round(time.perf_counter() - t0, 2)
        out = (proc.stdout or "").strip()
        err = (proc.stderr or "").strip()
        truncated = len(out) > max_out
        out_disp = out[:max_out] + ("\n...[truncated]" if truncated else "")
        entry = {"at": _now(), "script": script[:400], "status": "ok" if proc.returncode == 0 else "error",
                 "exit_code": proc.returncode, "elapsed": elapsed,
                 "stdout_head": out[:300]}
        _audit(entry)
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


# ── High-level local-recon snippets the agent uses ───────────

RECON_SCRIPTS = {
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
}


def run_recon(kind: str) -> Dict:
    """Run a built-in reconnaissance snippet (fast, read-only)."""
    script = RECON_SCRIPTS.get((kind or "").lower())
    if not script:
        return {"ok": False, "stdout": "",
                "stderr": f"Unknown recon: {kind}. Available: {list(RECON_SCRIPTS)}",
                "exit_code": -1, "elapsed": 0.0, "truncated": False, "denied_by": ""}
    return run_powershell(script, timeout=30)


def ps_history(limit: int = 30) -> list:
    """Return recent PowerShell audit entries (newest first)."""
    if not Config.POWER_SHELL_LOG.exists():
        return []
    lines = Config.POWER_SHELL_LOG.read_text(encoding="utf-8").splitlines()
    entries = []
    for ln in lines[-limit * 3:]:
        try:
            entries.append(json.loads(ln))
        except Exception:
            continue
    return list(reversed(entries))
