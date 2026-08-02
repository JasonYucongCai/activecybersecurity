"""
Tier Operation Tools — IPP Weapons for the Dataset & Tiers
==========================================================
Registers "tier tools" and a "dataset sub-tool" as IPP BaseTools so any
agent (agentic defense agent, offense agent) can:

  • OPERATE TIERS — run a tier one-time, start/stop monitoring
    (each comprehensive check runs in its own process)
  • USE TIER CAPABILITIES — invoke a specific standard/advanced tool
    script directly (its own process)
  • QUERY THE DATASET — the database is a sub-tool: query findings,
    stats, system state, monitor status (decentralized DB service)

All tools go through the shared ToolRegistry (side-effect registration).
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List

from ipp.pipeline import BaseTool, ToolContext, ToolResult, PreparedInvocation

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

_STANDARD_DIR = _PROJECT_ROOT / "standard_check"
_ADVANCED_DIR = _PROJECT_ROOT / "advanced_check"


def _run_script(path: Path, args: List[str] = None, timeout: int = 900) -> Dict:
    """Run a standalone script as its own process; parse JSON output."""
    try:
        proc = subprocess.run(
            [sys.executable, str(path)] + (args or []),
            capture_output=True, text=True, timeout=timeout,
            encoding="utf-8", errors="replace",
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        out = proc.stdout.strip()
        if proc.returncode == 0 and out:
            return json.loads(out)
        return {"ok": False, "error": proc.stderr.strip()[:400] or "empty output"}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"timeout>{timeout}s"}
    except Exception as e:
        return {"ok": False, "error": str(e)}


# ════════════════════════════════════════════════════════════════
# 1. Tier Operation Tools (run / monitor a whole tier)
# ════════════════════════════════════════════════════════════════

class TierRunOnceTool(BaseTool):
    tool_name = "tier_run_once"
    tool_reference_name = "tierRunOnce"
    tool_schema = {"type": "function", "function": {
        "name": "tier_run_once",
        "description": "Run a tier's comprehensive one-time check (standard|agentic|advanced) in its own process and return the results.",
        "parameters": {"type": "object", "properties": {
            "tier": {"type": "string", "enum": ["standard", "agentic", "advanced"]}},
            "required": ["tier"]}}}

    async def validate_input(self, args, ctx):
        return [] if args.get("tier") in ("standard", "agentic", "advanced") \
            else ["tier must be standard|agentic|advanced"]

    async def invoke(self, args, ctx):
        tier = args.get("tier", "")
        if tier == "standard":
            path = _STANDARD_DIR / "run_once.py"
        elif tier == "advanced":
            path = _ADVANCED_DIR / "run_once.py"
        else:  # agentic: run the Tier-2 runner (LLM review included)
            from agentic_check.runner import run_once as agentic_once
            return ToolResult.ok(content=json.dumps(agentic_once(), ensure_ascii=True),
                                 data={"tier": tier, "mode": "once"})
        r = _run_script(path)
        return ToolResult.ok(content=json.dumps(r, ensure_ascii=True), data=r) \
            if r.get("ok", True) else ToolResult.fail(r.get("error", "failed"))


class TierMonitorTool(BaseTool):
    tool_name = "tier_monitor"
    tool_reference_name = "tierMonitor"
    requires_approval = True          # spawns a persistent background process
    tool_schema = {"type": "function", "function": {
        "name": "tier_monitor",
        "description": "Start or stop continuous monitoring for a tier (standard|advanced). Requires approval.",
        "parameters": {"type": "object", "properties": {
            "action": {"type": "string", "enum": ["start", "stop"]},
            "tier": {"type": "string", "enum": ["standard", "advanced"]},
            "interval": {"type": "integer"}},
            "required": ["action", "tier"]}}}

    async def prepare_invocation(self, args, ctx):
        if not ctx.user_approved:
            return PreparedInvocation(
                approved=False, cancelled=True,
                message="'tier_monitor' needs user approval (spawns a monitor process)",
            )
        return PreparedInvocation(approved=True)

    async def invoke(self, args, ctx):
        action = args.get("action", "start")
        tier = args.get("tier", "standard")
        if action == "stop":
            from standard_check import stop_monitoring as standard_stop
            from advanced_check import stop_monitoring as advanced_stop
            if tier == "standard":
                standard_stop()
            else:
                advanced_stop()
            return ToolResult.ok(content=json.dumps(
                {"ok": True, "tier": tier, "action": "stopped"}, ensure_ascii=True))
        interval = int(args.get("interval", 60))
        if tier == "standard":
            from standard_check import start_monitoring as standard_monitor
            standard_monitor(interval)
        else:
            from advanced_check import start_monitoring as advanced_monitor
            advanced_monitor(interval)
        return ToolResult.ok(content=json.dumps(
            {"ok": True, "tier": tier, "action": "started",
             "interval": interval}, ensure_ascii=True))


# ════════════════════════════════════════════════════════════════
# 2. Tier Capability Tools (invoke one tool script directly)
# ════════════════════════════════════════════════════════════════

class StandardToolTool(BaseTool):
    tool_name = "standard_tool"
    tool_reference_name = "standardTool"
    tool_schema = {"type": "function", "function": {
        "name": "standard_tool",
        "description": "Run one standard-check tool script in its own process: system_baseline | process_review | network_review | security_posture | persistence_audit",
        "parameters": {"type": "object", "properties": {
            "tool": {"type": "string",
                     "enum": ["system_baseline", "process_review",
                              "network_review", "security_posture",
                              "persistence_audit"]}},
            "required": ["tool"]}}}

    async def validate_input(self, args, ctx):
        valid = {"system_baseline", "process_review", "network_review",
                 "security_posture", "persistence_audit"}
        return [] if args.get("tool") in valid else [f"tool must be one of {sorted(valid)}"]

    async def invoke(self, args, ctx):
        path = _STANDARD_DIR / "tools" / f"{args['tool']}.py"
        r = _run_script(path, timeout=120)
        return ToolResult.ok(content=json.dumps(r, ensure_ascii=True), data=r) \
            if r.get("ok", True) else ToolResult.fail(r.get("error", "failed"))


class AdvancedToolTool(BaseTool):
    tool_name = "advanced_tool"
    tool_reference_name = "advancedTool"
    tool_schema = {"type": "function", "function": {
        "name": "advanced_tool",
        "description": "Run one advanced-check tool script in its own process: statistical_anomaly | mitre_mapper | memory_forensics | sigma_engine | pe_analyzer | threat_intel | deepseek_agent | etw_consumer | deep_analyze",
        "parameters": {"type": "object", "properties": {
            "tool": {"type": "string",
                     "enum": ["statistical_anomaly", "mitre_mapper",
                              "memory_forensics", "sigma_engine", "pe_analyzer",
                              "threat_intel", "deepseek_agent", "etw_consumer",
                              "deep_analyze"]},
            "arg": {"type": "string", "description": "Optional argument (e.g. exe path for pe_analyzer, IP for threat_intel)"}},
            "required": ["tool"]}}}

    async def validate_input(self, args, ctx):
        valid = {"statistical_anomaly", "mitre_mapper", "memory_forensics",
                 "sigma_engine", "pe_analyzer", "threat_intel",
                 "deepseek_agent", "etw_consumer", "deep_analyze"}
        return [] if args.get("tool") in valid else [f"tool must be one of {sorted(valid)}"]

    async def invoke(self, args, ctx):
        path = _ADVANCED_DIR / "tools" / f"{args['tool']}.py"
        argv = [args["arg"]] if args.get("arg") else []
        r = _run_script(path, argv, timeout=900)
        return ToolResult.ok(content=json.dumps(r, ensure_ascii=True), data=r) \
            if r.get("ok", True) else ToolResult.fail(r.get("error", "failed"))


# ════════════════════════════════════════════════════════════════
# 3. Dataset Sub-Tool (the database as a tool)
# ════════════════════════════════════════════════════════════════

class DbQueryTool(BaseTool):
    tool_name = "db_query"
    tool_reference_name = "dbQuery"
    tool_schema = {"type": "function", "function": {
        "name": "db_query",
        "description": "Query the findings dataset (decentralized DB): filters by tier/flag_level/status/category; or get stats/full state.",
        "parameters": {"type": "object", "properties": {
            "op": {"type": "string", "enum": ["findings", "stats", "full", "system", "monitor"]},
            "tier": {"type": "string"}, "flag_level": {"type": "integer"},
            "status": {"type": "string"}, "category": {"type": "string"},
            "limit": {"type": "integer"}},
            "required": ["op"]}}}

    async def validate_input(self, args, ctx):
        return [] if args.get("op") in ("findings", "stats", "full", "system", "monitor") \
            else ["op must be findings|stats|full|system|monitor"]

    async def invoke(self, args, ctx):
        from database import (
            get_findings, get_stats, get_full_state, get_system_state,
            get_monitor_status,
        )
        op = args.get("op", "findings")
        try:
            if op == "findings":
                data = get_findings(tier=args.get("tier"),
                                    flag_level=args.get("flag_level"),
                                    status=args.get("status"),
                                    category=args.get("category"))
                data = data[: int(args.get("limit", 50))]
            elif op == "stats":
                data = get_stats()
            elif op == "system":
                data = get_system_state()
            elif op == "monitor":
                data = get_monitor_status()
            else:
                data = get_full_state()
            return ToolResult.ok(content=json.dumps(data, ensure_ascii=True, default=str),
                                 data={"op": op})
        except Exception as e:
            return ToolResult.fail(f"db_query: {e}")


# ════════════════════════════════════════════════════════════════
# 4. Defense PowerShell Capability (agentic check)
#    Distinct names (ps_*) so they don't clash with the offense
#    wing's `powershell` / `local_recon` weapons.
# ════════════════════════════════════════════════════════════════

class PsExecuteTool(BaseTool):
    tool_name = "ps_execute"
    tool_reference_name = "psExecute"
    requires_approval = True          # arbitrary local code execution
    tool_schema = {"type": "function", "function": {
        "name": "ps_execute",
        "description": "Execute a PowerShell script on THIS host (the defending system) for investigation/neutralization. Guardrailed: destructive or self-disabling commands are blocked. Requires approval.",
        "parameters": {"type": "object", "properties": {
            "script": {"type": "string", "description": "PowerShell script"},
            "timeout": {"type": "integer", "description": "Timeout seconds, default 60"}},
            "required": ["script"]}}}

    async def validate_input(self, args, ctx):
        return [] if (args.get("script") or "").strip() else ["script required"]

    async def prepare_invocation(self, args, ctx):
        if not ctx.user_approved:
            return PreparedInvocation(
                approved=False, cancelled=True,
                message="'ps_execute' needs user approval (local code execution)",
            )
        return PreparedInvocation(approved=True)

    async def invoke(self, args, ctx):
        from agentic_check.powershell import run_powershell
        r = run_powershell(args.get("script", ""), int(args.get("timeout", 60)))
        return ToolResult.ok(content=json.dumps(r, ensure_ascii=True), data=r) \
            if r.get("ok") else ToolResult.fail(
                r.get("stderr") or r.get("denied_by") or "failed", data=r)


class PsReconTool(BaseTool):
    tool_name = "ps_recon"
    tool_reference_name = "psRecon"
    tool_schema = {"type": "function", "function": {
        "name": "ps_recon",
        "description": "Run a built-in read-only defense recon snippet: processes, network, listeners, firewall, services, dns_cache, hosts, suspicious_ps, defender, failed_logins, new_users, installed_programs, persistence, critical_dlls, scheduled_tasks.",
        "parameters": {"type": "object", "properties": {
            "kind": {"type": "string"}}, "required": ["kind"]}}}

    async def validate_input(self, args, ctx):
        from agentic_check.powershell import RECON_DEFENSE
        return [] if args.get("kind") in RECON_DEFENSE \
            else [f"kind must be one of {sorted(RECON_DEFENSE)}"]

    async def invoke(self, args, ctx):
        from agentic_check.powershell import run_recon
        r = run_recon(args.get("kind", ""))
        return ToolResult.ok(content=json.dumps(r, ensure_ascii=True), data=r) \
            if r.get("ok") else ToolResult.fail(
                r.get("stderr") or "failed", data=r)


class PsHistoryTool(BaseTool):
    tool_name = "ps_history"
    tool_reference_name = "psHistory"
    tool_schema = {"type": "function", "function": {
        "name": "ps_history",
        "description": "Recent PowerShell execution audit log entries (defense).",
        "parameters": {"type": "object", "properties": {
            "limit": {"type": "integer"}}}}}

    async def invoke(self, args, ctx):
        from agentic_check.powershell import ps_history
        return ToolResult.ok(
            content=json.dumps({"ok": True, "entries": ps_history(
                int(args.get("limit", 20)))}, ensure_ascii=True))


# ════════════════════════════════════════════════════════════════
# Side-effect registration — instantiate once on import
# ════════════════════════════════════════════════════════════════

_REGISTERED = (
    TierRunOnceTool(), TierMonitorTool(),
    StandardToolTool(), AdvancedToolTool(), DbQueryTool(),
    PsExecuteTool(), PsReconTool(), PsHistoryTool(),
)


def register_all() -> int:
    """Explicit (idempotent) re-registration; returns tool count."""
    from ipp.registries import get_tool_registry
    reg = get_tool_registry()
    for t in _REGISTERED:
        reg.register(t)
    return len(_REGISTERED)


# trigger registration on import
register_all()
