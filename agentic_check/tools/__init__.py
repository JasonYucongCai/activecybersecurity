"""
ActiveCyberDefense — Tools Bridge for Codex Agent
==================================================
Provides the `from tools.api import TOOLS, TOOL_MAP, execute_tool`
import that codex_agent/engine.py expects.
"""

from codex_tool.tools import TOOLS, TOOL_MAP, execute_tool

__all__ = ["TOOLS", "TOOL_MAP", "execute_tool"]
