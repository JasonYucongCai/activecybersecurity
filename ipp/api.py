"""
IPP — api.py : Unified Decentralized API Layer
==============================================
The single access point for all peer protocols. Following the pattern
`agents/api · tools/api · mcp/api · kg/api · ref/api`, this module
exposes the shared platform-level services:

    get_engine_registry()   → ACP  (multi-agent)
    get_tool_registry()     → MCP  (tool dispatch)
    get_knowledge_graph()   → KGP  (facts/relations)
    get_reference_manager() → RP   (threat references)
    get_hook_system()       → hooks (lifecycle interception)

The API layer is decentralized: consumers never construct or own the
protocol implementations; they query them lazily here.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from .registries import (
    EngineRegistry, ToolRegistry,
    get_engine_registry as _eng,
    get_tool_registry as _tools,
)
from .knowledge import KnowledgeGraphAPI, get_knowledge_graph as _kg
from .reference import ReferenceManager, get_reference_manager as _ref
from .agent import AgentRegistry, get_agent_registry as _acp
from .hooks import HookSystem

# Default persistence paths (relative to the project root)
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
KG_PATH = _PROJECT_ROOT / "database" / "knowledge_graph.json"
REF_PATH = _PROJECT_ROOT / "database" / "references.json"


# ── Singleton hook system (plain object; no lazy construction needed) ──
_hooks: Optional[HookSystem] = None


def get_hook_system() -> HookSystem:
    global _hooks
    if _hooks is None:
        _hooks = HookSystem()
    return _hooks


def get_engine_registry() -> EngineRegistry:
    return _eng()


def get_tool_registry() -> ToolRegistry:
    return _tools()


def get_knowledge_graph(path: Optional[Path] = None) -> KnowledgeGraphAPI:
    """Shared platform KG, persisted at database/knowledge_graph.json."""
    kg = _kg(path=path or KG_PATH)
    if path is None and not kg._path:
        kg._path = KG_PATH
    return kg


def get_reference_manager(path: Optional[Path] = None) -> ReferenceManager:
    return _ref(path=path or REF_PATH)


def get_agent_registry() -> AgentRegistry:
    return _acp()


def platform_status() -> dict:
    """Aggregate status of all IPP services (for dashboards)."""
    kg = get_knowledge_graph()
    ref = get_reference_manager()
    tools = get_tool_registry()
    engines = get_engine_registry()
    hooks = get_hook_system()
    return {
        "ipp": {
            "kg": kg.status(),
            "rp": ref.status(),
            "tools": tools.summary(),
            "engines": engines.summary(),
            "hooks": {"events": hooks.event_names()},
        }
    }
