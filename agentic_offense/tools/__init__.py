"""
ActiveCyberOffense — Tools Bridge
=================================
Provides the `from .tools.api import TOOLS, TOOL_MAP, execute_tool` import
that agent/engine.py expects (same pattern as agentic_check).
"""
from ..weapons import TOOLS, TOOL_MAP, execute_tool

__all__ = ["TOOLS", "TOOL_MAP", "execute_tool"]
