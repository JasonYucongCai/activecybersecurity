"""
ActiveCyberOffense — Tools API (IPP bridge)
===========================================
Public interface for the offense agent's tools:

  • flat dispatch  — TOOLS, TOOL_MAP, execute_tool (legacy agent loop)
  • IPP dispatch   — registry.execute(name, args, ctx) via shared
    ToolRegistry (4-stage pipeline with legal-boundary approval gates)
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, Optional

_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from . import TOOLS, TOOL_MAP, execute_tool
from ..weapons import ipp_weapons  # noqa: F401 — side-effect registration

from ipp.registries import get_tool_registry
from ipp.pipeline import ToolContext, ToolResult


def ipp_execute(name: str, args: Dict[str, Any],
                ctx: Optional[ToolContext] = None,
                approved: bool = False) -> ToolResult:
    """Run a weapon through the IPP 4-stage pipeline."""
    tool_ctx = ctx or ToolContext()
    if approved:
        tool_ctx.user_approved = True
    return get_tool_registry().execute(name, args or {}, tool_ctx)


def weapon_names() -> list:
    return sorted(get_tool_registry().ids())


def weapon_schemas() -> list:
    return get_tool_registry().get_all_definitions()


__all__ = ["TOOLS", "TOOL_MAP", "execute_tool",
           "ipp_execute", "weapon_names", "weapon_schemas", "ipp_weapons"]

