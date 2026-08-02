"""
ActiveCyberDefense — Tools Bridge for Codex Agent
==================================================
Provides the `from tools.api import TOOLS, TOOL_MAP, execute_tool`
import that codex_agent/engine.py expects.

IPP: after the flat imports resolve, the 19 codex tools are registered
as BaseTools in the shared ToolRegistry (side-effect registration).
"""

from codex_tool.tools import TOOLS, TOOL_MAP, execute_tool

# IPP side-effect registration (imported after flat chain completes to
# avoid the circular `tools → codex_tool.tools → ipp_tools → tools` cycle).
from codex_tool.ipp_tools import register_all  # noqa: E402
register_all()

__all__ = ["TOOLS", "TOOL_MAP", "execute_tool"]
