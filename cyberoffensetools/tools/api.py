"""
ActiveCyberOffense — Tools API (IPP unified interface)
======================================================
Single public entry point for the counter-strike tool layer,
following the IPP `api.py` pattern.

Exposes:
  • flat functions (legacy)        — block_ip, sinkhole_domain, …
  • IPP ToolRegistry dispatch      — execute(name, args, ctx)
  • registry summary               — tools(), tool_schemas()
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

# Ensure the project root is importable so `ipp` resolves.
_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from .blocklist import block_ip, unblock_ip, list_blocks
from .sinkhole import sinkhole_domain, unsinkhole_domain, list_sinkholes
from .abuse_report import generate_abuse_report, abuse_contact_for
from .osint import enrich_target, resolve_target
from .tarpit import start_tarpit, stop_tarpit
from .db_bridge import get_attacker_targets, summary as db_summary
from . import ipp_tools  # noqa: F401 — side-effect registration

from ipp.registries import get_tool_registry
from ipp.pipeline import ToolContext, ToolResult


def execute(name: str, args: Dict[str, Any],
            ctx: Optional[ToolContext] = None) -> ToolResult:
    """IPP dispatch through the shared ToolRegistry (4-stage pipeline)."""
    return get_tool_registry().execute(name, args or {}, ctx or ToolContext())


def tool_names() -> List[str]:
    return sorted(get_tool_registry().ids())


def tool_schemas() -> List[dict]:
    return get_tool_registry().get_all_definitions()


def summary() -> dict:
    return get_tool_registry().summary()


__all__ = [
    "block_ip", "unblock_ip", "list_blocks",
    "sinkhole_domain", "unsinkhole_domain", "list_sinkholes",
    "generate_abuse_report", "abuse_contact_for",
    "enrich_target", "resolve_target",
    "start_tarpit", "stop_tarpit",
    "get_attacker_targets", "db_summary",
    "execute", "tool_names", "tool_schemas", "summary",
    "ipp_tools",
]
