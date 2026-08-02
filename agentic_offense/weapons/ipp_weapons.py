"""
ActiveCyberOffense — IPP Weapon Registration
============================================
Registers the counter-strike weapons as IPP `BaseTool` subclasses in the
shared `ToolRegistry` (side-effect registration on import).

Weapons now run the full 4-stage pipeline:

    resolve  →  validate  →  prepare  →  invoke

Stage 3 (`prepare_invocation`) is the **legal-boundary approval gate**:
firewall blocks, hosts-file sinkholes and arbitrary PowerShell that
could alter the host require user approval — the LLM can request it,
but execution is gated. This mirrors the Codex Local approval-store
pattern and enforces the platform's legal active-defense policy.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List

from ipp.pipeline import BaseTool, ToolContext, ToolResult, PreparedInvocation

_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from .strike import (
    weapon_enrich, weapon_block, weapon_unblock,
    weapon_sinkhole, weapon_unsinkhole, weapon_report, weapon_contact,
    weapon_tarpit_start, weapon_tarpit_stop, weapon_full_strike,
    weapon_list_targets, weapon_status, weapon_ps, weapon_recon,
    weapon_ps_history,
)


def _json_result(result: dict) -> ToolResult:
    if isinstance(result, dict) and result.get("ok"):
        return ToolResult.ok(
            content=json.dumps(result, default=str, ensure_ascii=False),
            data=result)
    msg = ""
    if isinstance(result, dict):
        msg = str(result.get("message") or result.get("error") or result)
    return ToolResult.fail(msg or "failed",
                           data=result if isinstance(result, dict) else {})


# ════════════════════════════════════════════════════════════════
# IPP Weapon classes
# ════════════════════════════════════════════════════════════════

class EnrichWeapon(BaseTool):
    tool_name = "enrich"
    tool_reference_name = "weaponEnrich"
    tool_schema = {"type": "function", "function": {
        "name": "enrich",
        "description": "Passive OSINT on an attacker IP/domain/URL: RDAP/whois, DNS, Shodan, GreyNoise.",
        "parameters": {"type": "object", "properties": {
            "target": {"type": "string"}}, "required": ["target"]}}}

    async def invoke(self, args, ctx):
        return _json_result(weapon_enrich(args.get("target", "")))


class BlockWeapon(BaseTool):
    tool_name = "block"
    tool_reference_name = "weaponBlock"
    requires_approval = True          # legal gate: firewall change
    tool_schema = {"type": "function", "function": {
        "name": "block",
        "description": "Windows Firewall inbound block of an attacker IP/CIDR. Requires Administrator + user approval.",
        "parameters": {"type": "object", "properties": {
            "target": {"type": "string"}, "note": {"type": "string"}},
            "required": ["target"]}}}

    async def validate_input(self, args, ctx):
        return [] if (args.get("target") or "").strip() else ["target required"]

    async def prepare_invocation(self, args, ctx):
        if not ctx.user_approved:
            return PreparedInvocation(
                approved=False, cancelled=True,
                message="'block' needs user approval (firewall modification)",
            )
        return PreparedInvocation(approved=True)

    async def invoke(self, args, ctx):
        return _json_result(weapon_block(args.get("target", ""),
                                         args.get("note", "")))


class UnblockWeapon(BaseTool):
    tool_name = "unblock"
    tool_reference_name = "weaponUnblock"
    requires_approval = True
    tool_schema = {"type": "function", "function": {
        "name": "unblock",
        "description": "Remove a firewall block.",
        "parameters": {"type": "object", "properties": {
            "target": {"type": "string"}}, "required": ["target"]}}}

    async def invoke(self, args, ctx):
        return _json_result(weapon_unblock(args.get("target", "")))


class SinkholeWeapon(BaseTool):
    tool_name = "sinkhole"
    tool_reference_name = "weaponSinkhole"
    requires_approval = True          # legal gate: hosts file change
    tool_schema = {"type": "function", "function": {
        "name": "sinkhole",
        "description": "DNS-sinkhole a malicious domain in this host's hosts file. Requires Administrator + approval.",
        "parameters": {"type": "object", "properties": {
            "target": {"type": "string"}}, "required": ["target"]}}}

    async def validate_input(self, args, ctx):
        return [] if (args.get("target") or "").strip() else ["target required"]

    async def prepare_invocation(self, args, ctx):
        if not ctx.user_approved:
            return PreparedInvocation(
                approved=False, cancelled=True,
                message="'sinkhole' needs user approval (hosts file modification)",
            )
        return PreparedInvocation(approved=True)

    async def invoke(self, args, ctx):
        return _json_result(weapon_sinkhole(args.get("target", "")))


class UnsinkholeWeapon(BaseTool):
    tool_name = "unsinkhole"
    tool_reference_name = "weaponUnsinkhole"
    requires_approval = True
    tool_schema = {"type": "function", "function": {
        "name": "unsinkhole",
        "description": "Remove a domain from the hosts sinkhole.",
        "parameters": {"type": "object", "properties": {
            "target": {"type": "string"}}, "required": ["target"]}}}

    async def invoke(self, args, ctx):
        return _json_result(weapon_unsinkhole(args.get("target", "")))


class ReportWeapon(BaseTool):
    tool_name = "report"
    tool_reference_name = "weaponReport"
    tool_schema = {"type": "function", "function": {
        "name": "report",
        "description": "Generate a formal abuse report for an attacker (saved as file for ISP/CERT review).",
        "parameters": {"type": "object", "properties": {
            "target": {"type": "string"}, "note": {"type": "string"}},
            "required": ["target"]}}}

    async def invoke(self, args, ctx):
        return _json_result(weapon_report(args.get("target", ""),
                                          args.get("note", "")))


class ContactWeapon(BaseTool):
    tool_name = "contact"
    tool_reference_name = "weaponContact"
    tool_schema = {"type": "function", "function": {
        "name": "contact",
        "description": "Find the upstream org + abuse email via RDAP.",
        "parameters": {"type": "object", "properties": {
            "target": {"type": "string"}}, "required": ["target"]}}}

    async def invoke(self, args, ctx):
        return _json_result(weapon_contact(args.get("target", "")))


class TarpitStartWeapon(BaseTool):
    tool_name = "tarpit_start"
    tool_reference_name = "weaponTarpitStart"
    tool_schema = {"type": "function", "function": {
        "name": "tarpit_start",
        "description": "Start the deception tarpit (port 4444).",
        "parameters": {"type": "object", "properties": {}}}}

    async def invoke(self, args, ctx):
        return _json_result(weapon_tarpit_start())


class TarpitStopWeapon(BaseTool):
    tool_name = "tarpit_stop"
    tool_reference_name = "weaponTarpitStop"
    tool_schema = {"type": "function", "function": {
        "name": "tarpit_stop",
        "description": "Stop the deception tarpit.",
        "parameters": {"type": "object", "properties": {}}}}

    async def invoke(self, args, ctx):
        return _json_result(weapon_tarpit_stop())


class FullStrikeWeapon(BaseTool):
    tool_name = "full_strike"
    tool_reference_name = "weaponFullStrike"
    requires_approval = True          # playbook touches firewall/hosts
    tool_schema = {"type": "function", "function": {
        "name": "full_strike",
        "description": "One-click playbook: enrich → block → sinkhole (if domain) → report (+optional tarpit). Requires approval.",
        "parameters": {"type": "object", "properties": {
            "target": {"type": "string"}, "note": {"type": "string"},
            "with_tarpit": {"type": "boolean"}}, "required": ["target"]}}}

    async def prepare_invocation(self, args, ctx):
        if not ctx.user_approved:
            return PreparedInvocation(
                approved=False, cancelled=True,
                message="'full_strike' needs user approval (touches firewall/hosts)",
            )
        return PreparedInvocation(approved=True)

    async def invoke(self, args, ctx):
        return _json_result(weapon_full_strike(
            args.get("target", ""), args.get("note", "")))


class ListTargetsWeapon(BaseTool):
    tool_name = "list_targets"
    tool_reference_name = "weaponListTargets"
    tool_schema = {"type": "function", "function": {
        "name": "list_targets",
        "description": "List confirmed attacker targets from the defense DB.",
        "parameters": {"type": "object", "properties": {
            "limit": {"type": "integer"}}}}}

    async def invoke(self, args, ctx):
        return _json_result(weapon_list_targets(int(args.get("limit", 30))))


class StatusWeapon(BaseTool):
    tool_name = "status"
    tool_reference_name = "weaponStatus"
    tool_schema = {"type": "function", "function": {
        "name": "status",
        "description": "Countermeasure status: blocks, sinkholes, tarpit, DB targets.",
        "parameters": {"type": "object", "properties": {}}}}

    async def invoke(self, args, ctx):
        return _json_result(weapon_status())


class PowerShellWeapon(BaseTool):
    tool_name = "powershell"
    tool_reference_name = "weaponPowerShell"
    requires_approval = True          # arbitrary local code execution
    tool_schema = {"type": "function", "function": {
        "name": "powershell",
        "description": "Execute a PowerShell script on THIS host (the defending system). Guardrailed; destructive host commands are blocked. Requires approval.",
        "parameters": {"type": "object", "properties": {
            "script": {"type": "string"}, "timeout": {"type": "integer"}},
            "required": ["script"]}}}

    async def validate_input(self, args, ctx):
        return [] if (args.get("script") or "").strip() else ["script required"]

    async def prepare_invocation(self, args, ctx):
        if not ctx.user_approved:
            return PreparedInvocation(
                approved=False, cancelled=True,
                message="'powershell' needs user approval (local code execution)",
            )
        return PreparedInvocation(approved=True)

    async def invoke(self, args, ctx):
        return _json_result(weapon_ps(args.get("script", ""),
                                      int(args.get("timeout", 60))))


class LocalReconWeapon(BaseTool):
    tool_name = "local_recon"
    tool_reference_name = "weaponLocalRecon"
    tool_schema = {"type": "function", "function": {
        "name": "local_recon",
        "description": "Run a built-in read-only local recon snippet (processes/network/listeners/firewall/services/dns_cache/hosts/suspicious_ps).",
        "parameters": {"type": "object", "properties": {
            "kind": {"type": "string"}}, "required": ["kind"]}}}

    async def validate_input(self, args, ctx):
        kinds = ("processes", "network", "listeners", "firewall", "services",
                 "dns_cache", "hosts", "suspicious_ps")
        return ([] if (args.get("kind") or "") in kinds
                else [f"kind must be one of {kinds}"])

    async def invoke(self, args, ctx):
        return _json_result(weapon_recon(args.get("kind", "")))


class PsHistoryWeapon(BaseTool):
    tool_name = "ps_history"
    tool_reference_name = "weaponPsHistory"
    tool_schema = {"type": "function", "function": {
        "name": "ps_history",
        "description": "Recent PowerShell execution audit log entries.",
        "parameters": {"type": "object", "properties": {
            "limit": {"type": "integer"}}}}}

    async def invoke(self, args, ctx):
        return _json_result(weapon_ps_history(int(args.get("limit", 20))))


# ════════════════════════════════════════════════════════════════
# Side-effect registration — instantiate once on import
# ════════════════════════════════════════════════════════════════

_REGISTERED = (
    EnrichWeapon(), BlockWeapon(), UnblockWeapon(),
    SinkholeWeapon(), UnsinkholeWeapon(), ReportWeapon(), ContactWeapon(),
    TarpitStartWeapon(), TarpitStopWeapon(), FullStrikeWeapon(),
    ListTargetsWeapon(), StatusWeapon(), PowerShellWeapon(),
    LocalReconWeapon(), PsHistoryWeapon(),
)


def register_all() -> int:
    """Explicit (idempotent) re-registration; returns weapon count."""
    from ipp.registries import get_tool_registry
    reg = get_tool_registry()
    for w in _REGISTERED:
        reg.register(w)
    return len(_REGISTERED)
