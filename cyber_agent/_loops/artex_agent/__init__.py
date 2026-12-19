"""ARTEX-style multi-agent penetration testing loop.

Replicates ARTEX's dual-graph architecture (asset graph + exploration graph
linked by anchors), event-driven planner/worker engine, durable per-task
todolist, shared searchable worker traces and node-scoped subagents, without
Docker or AGPL-licensed code.

Public API:
    from cyber_agent._loops.artex_agent import ArtexEngine, run_demo, run_artex

The graph store lives in ``cyber_agent/_special_tools/artex_graph.py``.
"""

from .engine import ArtexEngine, EngineResult, run_artex, run_demo
from .subagents import SUBAGENTS, get_subagent, list_subagents, run_graph_subagent

__all__ = [
    "ArtexEngine",
    "EngineResult",
    "SUBAGENTS",
    "get_subagent",
    "list_subagents",
    "run_graph_subagent",
    "run_artex",
    "run_demo",
]
