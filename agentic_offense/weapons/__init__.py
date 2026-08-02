"""
ActiveCyberOffense — Weapons (Tool Definitions + Dispatch)
==========================================================
The counter-strike agent's tool registry. Exposes the JSON schemas the
LLM uses for function calling, plus the `execute_tool` dispatcher that
`agent/engine.py` invokes.

Tools (15):
  enrich / block / unblock / sinkhole / unsinkhole / report / contact /
  tarpit_start / tarpit_stop / full_strike / list_targets / status /
  powershell / local_recon / ps_history

IPP: the same tools are also registered as `BaseTool` subclasses in the
shared `ToolRegistry` via `ipp_weapons` (side-effect on import) — those
run the 4-stage pipeline with legal-boundary approval gates.
"""

from __future__ import annotations

import json
import logging

from . import strike
from . import ipp_weapons  # noqa: F401 — side-effect IPP registration

logger = logging.getLogger("offense.weapons")

# ══════════════════════════════════════════════════════════════════
# Tool schemas (function calling format)
# ══════════════════════════════════════════════════════════════════

TOOLS = [
    {"type": "function", "function": {"name": "enrich", "description": "Passive OSINT on an attacker IP/domain/URL: RDAP/whois org, ASN, country, CIDR, DNS records, Shodan ports, GreyNoise classification. Read-only, always safe.", "parameters": {"type": "object", "properties": {"target": {"type": "string", "description": "Attacker IP, domain, or full URL"}}, "required": ["target"]}}},
    {"type": "function", "function": {"name": "block", "description": "Windows Firewall inbound block of the attacker IP/CIDR (auto-resolves domains/URLs to IP). Requires Administrator. Use for confirmed attackers.", "parameters": {"type": "object", "properties": {"target": {"type": "string"}, "note": {"type": "string", "description": "Evidence note, e.g. 'brute-force event 4625'"}}, "required": ["target"]}}},
    {"type": "function", "function": {"name": "unblock", "description": "Remove a firewall block previously created by this toolkit.", "parameters": {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]}}},
    {"type": "function", "function": {"name": "sinkhole", "description": "DNS-sinkhole a malicious domain on this host (hosts file → 0.0.0.0, auto-backup). Requires Administrator.", "parameters": {"type": "object", "properties": {"target": {"type": "string", "description": "Domain or URL to sinkhole"}}, "required": ["target"]}}},
    {"type": "function", "function": {"name": "unsinkhole", "description": "Remove a domain from the hosts-file sinkhole.", "parameters": {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]}}},
    {"type": "function", "function": {"name": "report", "description": "Generate a formal abuse report for an attacker IP/domain (RDAP abuse contact) and save it as a file for the ISP/CERT.", "parameters": {"type": "object", "properties": {"target": {"type": "string"}, "note": {"type": "string", "description": "Evidence summary"}}, "required": ["target"]}}},
    {"type": "function", "function": {"name": "contact", "description": "Find the upstream org + abuse email for an IP/domain via RDAP.", "parameters": {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]}}},
    {"type": "function", "function": {"name": "tarpit_start", "description": "Start the deception tarpit listener (port 4444) that stalls attacker connections. No admin needed.", "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {"name": "tarpit_stop", "description": "Stop the deception tarpit listener.", "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {"name": "full_strike", "description": "Run the full one-click counter-strike playbook: enrich → firewall block → DNS sinkhole (if domain) → abuse report (+ optional tarpit).", "parameters": {"type": "object", "properties": {"target": {"type": "string"}, "note": {"type": "string"}, "with_tarpit": {"type": "boolean"}}, "required": ["target"]}}},
    {"type": "function", "function": {"name": "list_targets", "description": "List confirmed attacker targets pulled from the shared defense database (database/findings.json).", "parameters": {"type": "object", "properties": {"limit": {"type": "integer"}}}}},
    {"type": "function", "function": {"name": "status", "description": "Countermeasure status: firewall blocks, sinkholes, tarpit state, DB target summary.", "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {"name": "powershell", "description": "Execute an arbitrary PowerShell script on THIS host (the defending system). Use to neutralize attacker footholds: kill malicious processes, remove persistence keys, disconnect connections, inspect services/firewall/hosts. Audit-logged; destructive host commands are blocked by guardrails.", "parameters": {"type": "object", "properties": {"script": {"type": "string", "description": "PowerShell script"}, "timeout": {"type": "integer", "description": "Timeout seconds, default 60"}}, "required": ["script"]}}},
    {"type": "function", "function": {"name": "local_recon", "description": "Run a built-in read-only local reconnaissance snippet. kinds: processes, network, listeners, firewall, services, dns_cache, hosts, suspicious_ps.", "parameters": {"type": "object", "properties": {"kind": {"type": "string", "enum": ["processes", "network", "listeners", "firewall", "services", "dns_cache", "hosts", "suspicious_ps"]}}, "required": ["kind"]}}},
    {"type": "function", "function": {"name": "ps_history", "description": "Recent PowerShell execution audit log entries.", "parameters": {"type": "object", "properties": {"limit": {"type": "integer"}}}}},
]

# ══════════════════════════════════════════════════════════════════
# Dispatch map
# ══════════════════════════════════════════════════════════════════

TOOL_MAP = {
    "enrich": strike.weapon_enrich,
    "block": strike.weapon_block,
    "unblock": strike.weapon_unblock,
    "sinkhole": strike.weapon_sinkhole,
    "unsinkhole": strike.weapon_unsinkhole,
    "report": strike.weapon_report,
    "contact": strike.weapon_contact,
    "tarpit_start": strike.weapon_tarpit_start,
    "tarpit_stop": strike.weapon_tarpit_stop,
    "full_strike": strike.weapon_full_strike,
    "list_targets": strike.weapon_list_targets,
    "status": strike.weapon_status,
    "powershell": strike.weapon_ps,
    "local_recon": strike.weapon_recon,
    "ps_history": strike.weapon_ps_history,
}


def execute_tool(name: str, args: dict) -> str:
    """Dispatch a weapon call; always returns a JSON string for the LLM."""
    fn = TOOL_MAP.get(name)
    if fn is None:
        return json.dumps({"ok": False,
                           "message": f"Unknown weapon: {name}. Available: {sorted(TOOL_MAP)}"})
    try:
        result = fn(**args) if args else fn()
        if isinstance(result, (dict, list)):
            return json.dumps(result, default=str)
        return str(result)
    except TypeError as e:
        return json.dumps({"ok": False, "message": f"Bad args for {name}: {e}"})
    except Exception as e:
        logger.exception(f"Weapon {name} crashed")
        return json.dumps({"ok": False, "message": f"{name} crashed: {e}"})
