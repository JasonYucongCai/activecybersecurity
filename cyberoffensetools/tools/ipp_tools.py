"""
ActiveCyberOffense — IPP Tool Registration
==========================================
Registers the counter-strike tools as IPP `BaseTool` subclasses in the
shared `ToolRegistry` (side-effect registration on import — no central
config).

Each tool wraps the flat implementation (blocklist/sinkhole/osint/…)
behind the 4-stage pipeline:

    resolve  →  validate  →  prepare  →  invoke

Dangerous tools (block, sinkhole, full_strike) declare
`requires_approval=True`, so `prepare_invocation` gates execution on
user approval — the approval gate is exactly the IPP "preparation"
stage described in the Codex Local architecture.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List

from ipp.pipeline import BaseTool, ToolContext, ToolResult, PreparedInvocation

# ── imports of the flat implementations ────────────────────────
from . import blocklist, sinkhole, abuse_report, osint, tarpit, db_bridge


def _json_result(result: dict) -> ToolResult:
    """Convert a flat dict result into an IPP ToolResult."""
    if isinstance(result, dict) and result.get("ok"):
        return ToolResult.ok(content=json.dumps(result, default=str, ensure_ascii=False),
                             data=result)
    msg = ""
    if isinstance(result, dict):
        msg = str(result.get("message") or result.get("error") or result)
    return ToolResult.fail(msg or "failed", data=result if isinstance(result, dict) else {})


# ════════════════════════════════════════════════════════════════
# IPP Tool classes
# ════════════════════════════════════════════════════════════════

class EnrichTool(BaseTool):
    tool_name = "enrich"
    tool_reference_name = "enrichTarget"
    tool_schema = {"type": "function", "function": {
        "name": "enrich",
        "description": "Passive OSINT on an attacker IP/domain/URL: RDAP/whois, DNS, Shodan, GreyNoise.",
        "parameters": {"type": "object", "properties": {
            "target": {"type": "string", "description": "IP, domain or full URL"}},
            "required": ["target"]}}}

    async def invoke(self, args: Dict[str, Any], ctx: ToolContext) -> ToolResult:
        return _json_result(osint.enrich_target(args.get("target", "")))


class BlockTool(BaseTool):
    tool_name = "block"
    tool_reference_name = "blockIp"
    requires_approval = True            # dangerous → prepare gate
    tool_schema = {"type": "function", "function": {
        "name": "block",
        "description": "Windows Firewall inbound block of an attacker IP/CIDR (auto-resolves domains). Requires Administrator.",
        "parameters": {"type": "object", "properties": {
            "target": {"type": "string"}, "note": {"type": "string"}},
            "required": ["target"]}}}

    async def validate_input(self, args: Dict[str, Any], ctx: ToolContext) -> List[str]:
        target = (args.get("target") or "").strip()
        if not target:
            return ["target is required"]
        return []

    async def prepare_invocation(self, args: Dict[str, Any], ctx: ToolContext) -> PreparedInvocation:
        if not ctx.user_approved:
            return PreparedInvocation(
                approved=False, cancelled=True,
                message=f"'{self.tool_name}' needs user approval to modify the firewall",
            )
        return PreparedInvocation(approved=True)

    async def invoke(self, args: Dict[str, Any], ctx: ToolContext) -> ToolResult:
        return _json_result(blocklist.block_ip(
            args.get("target", ""), note=args.get("note", "")))


class UnblockTool(BaseTool):
    tool_name = "unblock"
    tool_reference_name = "unblockIp"
    requires_approval = True
    tool_schema = {"type": "function", "function": {
        "name": "unblock",
        "description": "Remove a firewall block created by this toolkit.",
        "parameters": {"type": "object", "properties": {"target": {"type": "string"}},
                       "required": ["target"]}}}

    async def invoke(self, args: Dict[str, Any], ctx: ToolContext) -> ToolResult:
        return _json_result(blocklist.unblock_ip(args.get("target", "")))


class SinkholeTool(BaseTool):
    tool_name = "sinkhole"
    tool_reference_name = "sinkholeDomain"
    requires_approval = True
    tool_schema = {"type": "function", "function": {
        "name": "sinkhole",
        "description": "DNS-sinkhole a malicious domain on this host (hosts file → 0.0.0.0, auto-backup). Requires Administrator.",
        "parameters": {"type": "object", "properties": {"target": {"type": "string"}},
                       "required": ["target"]}}}

    async def validate_input(self, args: Dict[str, Any], ctx: ToolContext) -> List[str]:
        if not (args.get("target") or "").strip():
            return ["target is required"]
        return []

    async def prepare_invocation(self, args: Dict[str, Any], ctx: ToolContext) -> PreparedInvocation:
        if not ctx.user_approved:
            return PreparedInvocation(
                approved=False, cancelled=True,
                message="'sinkhole' needs user approval to modify the hosts file",
            )
        return PreparedInvocation(approved=True)

    async def invoke(self, args: Dict[str, Any], ctx: ToolContext) -> ToolResult:
        return _json_result(sinkhole.sinkhole_domain(args.get("target", "")))


class UnsinkholeTool(BaseTool):
    tool_name = "unsinkhole"
    tool_reference_name = "unsinkholeDomain"
    requires_approval = True
    tool_schema = {"type": "function", "function": {
        "name": "unsinkhole",
        "description": "Remove a domain from the hosts-file sinkhole.",
        "parameters": {"type": "object", "properties": {"target": {"type": "string"}},
                       "required": ["target"]}}}

    async def invoke(self, args: Dict[str, Any], ctx: ToolContext) -> ToolResult:
        return _json_result(sinkhole.unsinkhole_domain(args.get("target", "")))


class ReportTool(BaseTool):
    tool_name = "report"
    tool_reference_name = "generateAbuseReport"
    tool_schema = {"type": "function", "function": {
        "name": "report",
        "description": "Generate a formal abuse report for an attacker IP/domain (RDAP abuse contact) saved as a file.",
        "parameters": {"type": "object", "properties": {
            "target": {"type": "string"}, "note": {"type": "string"}},
            "required": ["target"]}}}

    async def invoke(self, args: Dict[str, Any], ctx: ToolContext) -> ToolResult:
        return _json_result(abuse_report.generate_abuse_report(
            args.get("target", ""),
            evidence={"trigger": args.get("note", "")} if args.get("note") else None))


class ContactTool(BaseTool):
    tool_name = "contact"
    tool_reference_name = "findAbuseContact"
    tool_schema = {"type": "function", "function": {
        "name": "contact",
        "description": "Find upstream org + abuse email for an IP/domain via RDAP.",
        "parameters": {"type": "object", "properties": {"target": {"type": "string"}},
                       "required": ["target"]}}}

    async def invoke(self, args: Dict[str, Any], ctx: ToolContext) -> ToolResult:
        return _json_result(abuse_report.abuse_contact_for(args.get("target", "")))


class TarpitStartTool(BaseTool):
    tool_name = "tarpit_start"
    tool_reference_name = "tarpitStart"
    tool_schema = {"type": "function", "function": {
        "name": "tarpit_start",
        "description": "Start the deception tarpit listener (port 4444) that stalls attacker connections.",
        "parameters": {"type": "object", "properties": {}}}}

    async def invoke(self, args: Dict[str, Any], ctx: ToolContext) -> ToolResult:
        return _json_result(tarpit.start_tarpit())


class TarpitStopTool(BaseTool):
    tool_name = "tarpit_stop"
    tool_reference_name = "tarpitStop"
    tool_schema = {"type": "function", "function": {
        "name": "tarpit_stop",
        "description": "Stop the deception tarpit listener.",
        "parameters": {"type": "object", "properties": {}}}}

    async def invoke(self, args: Dict[str, Any], ctx: ToolContext) -> ToolResult:
        return _json_result(tarpit.stop_tarpit())


class ListTargetsTool(BaseTool):
    tool_name = "list_targets"
    tool_reference_name = "listTargets"
    tool_schema = {"type": "function", "function": {
        "name": "list_targets",
        "description": "List confirmed attacker targets from the shared defense database.",
        "parameters": {"type": "object", "properties": {"limit": {"type": "integer"}}}}}

    async def invoke(self, args: Dict[str, Any], ctx: ToolContext) -> ToolResult:
        return _json_result({
            "ok": True,
            "targets": db_bridge.get_attacker_targets(int(args.get("limit", 30))),
            "summary": db_bridge.summary(),
        })


class StatusTool(BaseTool):
    tool_name = "status"
    tool_reference_name = "strikeStatus"
    tool_schema = {"type": "function", "function": {
        "name": "status",
        "description": "Countermeasure status: firewall blocks, sinkholes, tarpit, DB targets.",
        "parameters": {"type": "object", "properties": {}}}}

    async def invoke(self, args: Dict[str, Any], ctx: ToolContext) -> ToolResult:
        return _json_result({
            "ok": True,
            "firewall_blocks": blocklist.list_blocks(),
            "sinkholes": sinkhole.list_sinkholes(),
            "targets_in_db": db_bridge.summary(),
        })


# ════════════════════════════════════════════════════════════════
# Side-effect registration — instantiate once on import
# ════════════════════════════════════════════════════════════════

_REGISTERED = (
    EnrichTool(), BlockTool(), UnblockTool(),
    SinkholeTool(), UnsinkholeTool(), ReportTool(), ContactTool(),
    TarpitStartTool(), TarpitStopTool(), ListTargetsTool(), StatusTool(),
)


def register_all() -> int:
    """Explicit re-registration (idempotent). Returns tool count."""
    from ipp.registries import get_tool_registry
    reg = get_tool_registry()
    for t in _REGISTERED:
        reg.register(t)
    return len(_REGISTERED)
