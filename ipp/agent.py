"""
IPP — agent.py : ACP — Agent Communication Protocol
===================================================
Peer protocol for multi-agent orchestration (predates Google's A2A but
shares its core principle): agents discover each other through declared
capabilities, and agent internal state stays OPAQUE to collaborators.

    • AgentRegistry: side-effect registration + lazy factory creation
    • AgentInfo: capability card used for discovery
    • Sub-agent lifecycle: spawn → wait → collect (opaque handles)

Any agent engine (CodexEngine, OffenseEngine, future GrokEngine) can
register itself here; the web UI can hot-switch via the registry.
"""

from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional

from .protocol import IPP, IPPInput, IPPOutput
from .registries import EngineRegistry, get_engine_registry


@dataclass
class AgentInfo:
    """Capability card — the ONLY thing collaborators see (opacity)."""
    engine_id: str
    name: str
    description: str
    capabilities: List[str] = field(default_factory=list)  # e.g. ["defense-audit", "llm-review"]
    model: str = ""
    registered_at: str = field(default_factory=lambda: datetime.now().isoformat(timespec="seconds"))


@dataclass
class SubAgent:
    """Opaque sub-agent handle (internal state hidden from caller)."""
    agent_id: str
    name: str
    task: str
    status: str = "running"           # running | done | error
    result: str = ""
    spawned_at: float = field(default_factory=lambda: __import__("time").time())
    done_at: Optional[float] = None


class AgentRegistry(IPP):
    """Decentralized agent discovery + sub-agent lifecycle (ACP)."""

    name = "acp"

    def __init__(self, registry: Optional[EngineRegistry] = None):
        self._registry = registry or get_engine_registry()
        self._infos: Dict[str, AgentInfo] = {}
        self._subagents: Dict[str, SubAgent] = {}
        self._lock = threading.RLock()

    # ── Registration (side-effect, decentralized) ────────────
    def register_agent(self, info: AgentInfo,
                       factory: Callable[..., Any],
                       set_default: bool = False) -> None:
        with self._lock:
            self._registry.register_engine(
                info.engine_id, {
                    "name": info.name,
                    "description": info.description,
                    "capabilities": info.capabilities,
                    "model": info.model,
                }, factory, set_default=set_default)
            self._infos[info.engine_id] = info

    def discover(self, capability: str = "") -> List[AgentInfo]:
        """Discovery by capability (A2A-style agent cards)."""
        with self._lock:
            if not capability:
                return list(self._infos.values())
            return [i for i in self._infos.values()
                    if capability in i.capabilities]

    def create_agent(self, engine_id: str = "", **kwargs) -> Any:
        """Lazily create an agent engine via its factory."""
        return self._registry.create(engine_id, **kwargs)

    # ── Sub-agent lifecycle (opaque) ─────────────────────────
    def spawn_agent(self, name: str, task: str, context: str = "") -> dict:
        with self._lock:
            aid = "sa_" + uuid.uuid4().hex[:8]
            self._subagents[aid] = SubAgent(
                agent_id=aid, name=name, task=task,
                result=f"task={task}" + (f"\ncontext={context}" if context else ""),
            )
            # NOTE: real parallel execution would run the delegated engine;
            # here the handle stays opaque per ACP semantics.
            return {"agent_id": aid, "name": name, "status": "running"}

    def complete_agent(self, agent_id: str, result: str) -> bool:
        with self._lock:
            sa = self._subagents.get(agent_id)
            if sa is None:
                return False
            sa.status = "done"
            sa.result = result
            sa.done_at = __import__("time").time()
            return True

    def get_agent(self, agent_id: str) -> Optional[SubAgent]:
        with self._lock:
            return self._subagents.get(agent_id)

    def list_agents(self) -> List[dict]:
        with self._lock:
            return [{"agent_id": a.agent_id, "name": a.name, "task": a.task,
                     "status": a.status, "result": a.result[:200],
                     "spawned": a.spawned_at, "done": a.done_at}
                    for a in self._subagents.values()]

    def wait_agent(self, agent_id: str, timeout: int = 120) -> Optional[SubAgent]:
        import time
        t0 = time.time()
        while time.time() - t0 < timeout:
            with self._lock:
                sa = self._subagents.get(agent_id)
                if sa and sa.status != "running":
                    return sa
            time.sleep(0.5)
        return self.get_agent(agent_id)

    # ── IPP interface ────────────────────────────────────────
    def compute(self, inp: IPPInput) -> IPPOutput:
        op = inp.meta.get("op", "discover")
        payload = inp.payload or {}
        if op == "discover":
            return IPPOutput(payload=[i.__dict__ for i in self.discover(**payload)])
        if op == "spawn":
            return IPPOutput(payload=self.spawn_agent(**payload))
        if op == "list":
            return IPPOutput(payload=self.list_agents())
        if op == "wait":
            sa = self.wait_agent(**payload)
            return IPPOutput(payload=sa.__dict__ if sa else None)
        return IPPOutput.fail(f"Unknown ACP op: {op}")


# ── Singleton (lazy) ────────────────────────────────────────────
_agent_registry: Optional[AgentRegistry] = None
_ar_lock = threading.Lock()


def get_agent_registry() -> AgentRegistry:
    """Shared ACP agent registry (lazy singleton)."""
    global _agent_registry
    with _ar_lock:
        if _agent_registry is None:
            _agent_registry = AgentRegistry()
        return _agent_registry
