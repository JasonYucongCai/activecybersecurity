"""
IPP — registries.py : decentralized discovery
=============================================
Instead of a central Service Locator, discovery is decentralized:

  • side-effect registration — modules register themselves on import
  • registry acts only as a discovery intermediary (never controls
    lifecycle)
  • lazy query — `create()` / `get()` build on demand

EngineRegistry  (ACP level): agent engines, hot-switchable, multi-agent.
ToolRegistry    (MCP level): tools keyed by name, model-specific
                overrides, deferred (second-round) tools, 4-stage
                execution via pipeline.BaseTool.
"""

from __future__ import annotations

import threading
from typing import Any, Callable, Dict, List, Optional

from .pipeline import BaseTool, ToolContext, ToolResult
from .protocol import IPP

_lock = threading.RLock()


# ════════════════════════════════════════════════════════════════
# Generic registry
# ════════════════════════════════════════════════════════════════

class Registry:
    """Minimal generic registry with side-effect registration."""

    def __init__(self, kind: str = "entry"):
        self._kind = kind
        self._entries: Dict[str, Any] = {}
        self._default_id: Optional[str] = None

    def register(self, entry_id: str, entry: Any, *, set_default: bool = False) -> None:
        with _lock:
            self._entries[entry_id] = entry
            if set_default or self._default_id is None:
                self._default_id = entry_id

    def get(self, entry_id: str = "") -> Any:
        with _lock:
            return self._entries.get(entry_id or self._default_id or "")

    def ids(self) -> List[str]:
        with _lock:
            return list(self._entries.keys())

    def __contains__(self, entry_id: str) -> bool:
        return entry_id in self._entries


# ════════════════════════════════════════════════════════════════
# EngineRegistry — ACP: multi-agent registration
# ════════════════════════════════════════════════════════════════

class EngineRegistry(Registry):
    """Decentralized multi-agent registry.

    Any agent implementing chat()/chat_stream()/reset() can register
    itself with a factory; new agents (e.g. a Grok-driven one) plug in
    with zero changes to existing code.
    """

    def register_engine(
        self,
        engine_id: str,
        info: dict,
        factory: Callable[..., Any],
        *,
        set_default: bool = False,
    ) -> None:
        self.register(engine_id, (info, factory), set_default=set_default)

    def create(self, engine_id: str = "", **kwargs) -> Any:
        """Create an engine instance from its factory (lazy)."""
        with _lock:
            entry = self.get(engine_id)
        if entry is None:
            raise KeyError(f"No engine registered: {engine_id!r}")
        info, factory = entry
        return factory(**kwargs)

    def info(self, engine_id: str = "") -> dict:
        with _lock:
            entry = self.get(engine_id)
        return (entry[0] if entry else {})

    def summary(self) -> dict:
        with _lock:
            return {
                "engines": list(self._entries.keys()),
                "default": self._default_id,
            }


# ════════════════════════════════════════════════════════════════
# ToolRegistry — MCP level: tool discovery + dispatch
# ════════════════════════════════════════════════════════════════

class ToolRegistry(Registry):
    """O(1) name lookup + model-specific overrides + deferred tools.

    Mirrors the Rust codex-rs ToolRegistry: _tools (name → BaseTool),
    _model_specific (model_id → {name → BaseTool}), deferred set.
    """

    def __init__(self):
        super().__init__(kind="tool")
        self._tools_by_ref: Dict[str, BaseTool] = {}
        self._model_specific: Dict[str, Dict[str, BaseTool]] = {}
        self._deferred_tools: set = set()
        self._immediate_tools: set = set()

    def register(self, tool: BaseTool, *, model_id: str = "", deferred: bool = False) -> None:
        with _lock:
            if model_id:
                self._model_specific.setdefault(model_id, {})[tool.tool_name] = tool
            else:
                self._entries[tool.tool_name] = tool
                if getattr(tool, "tool_reference_name", None):
                    self._tools_by_ref[tool.tool_reference_name] = tool
            if deferred:
                self._deferred_tools.add(tool.tool_name)
            else:
                self._immediate_tools.add(tool.tool_name)

    def get_for_model(self, name: str, model_id: str = "") -> Optional[BaseTool]:
        with _lock:
            if model_id and name in self._model_specific.get(model_id, {}):
                return self._model_specific[model_id][name]
            return self._entries.get(name)

    def get_all_definitions(self) -> List[dict]:
        """All tool JSON schemas — sent in one shot (1M-token context)."""
        with _lock:
            return [t.tool_schema for t in self._entries.values() if t.tool_schema]

    def immediate_definitions(self) -> List[dict]:
        with _lock:
            return [t.tool_schema for n, t in self._entries.items()
                    if n in self._immediate_tools and t.tool_schema]

    def execute(self, name: str, args: dict, ctx: Optional[ToolContext] = None,
                model_id: str = "") -> ToolResult:
        """Run the 4-stage pipeline: resolve → validate → prepare → invoke."""
        tool = self.get_for_model(name, model_id)
        if tool is None:
            return ToolResult.fail(f"Unknown tool: {name!r}")
        return tool.execute(args, ctx or ToolContext())

    def summary(self) -> dict:
        with _lock:
            return {
                "tools": sorted(self._entries.keys()),
                "count": len(self._entries),
                "deferred": sorted(self._deferred_tools),
                "models": list(self._model_specific.keys()),
            }


# ════════════════════════════════════════════════════════════════
# Singletons (lazy) — the decentralized API layer entry points
# ════════════════════════════════════════════════════════════════

_engine_registry: Optional[EngineRegistry] = None
_tool_registry: Optional[ToolRegistry] = None


def get_engine_registry() -> EngineRegistry:
    global _engine_registry
    if _engine_registry is None:
        with _lock:
            if _engine_registry is None:
                _engine_registry = EngineRegistry()
    return _engine_registry


def get_tool_registry() -> ToolRegistry:
    global _tool_registry
    if _tool_registry is None:
        with _lock:
            if _tool_registry is None:
                _tool_registry = ToolRegistry()
    return _tool_registry
