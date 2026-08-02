"""
ActiveCyberOffense — Agentic Counter-Strike Agent (IPP architecture)
====================================================================
DeepSeek-Flash powered agent that orchestrates legal counter-strikes
against confirmed attackers, with full local PowerShell capability.

IPP (Information Processing Protocol) integration:
  • the agent is registered in the ACP AgentRegistry (opaque capability
    card, hot-switchable alongside the defense agent)
  • weapons are IPP BaseTools in the shared ToolRegistry (4-stage
    pipeline with legal-boundary approval gates)
  • HookSystem enforces the legal boundary (no hack-back)
  • KnowledgeGraph (KGP) records every strike as a graph fact
  • ContextSummarizer provides 3-level progressive compaction

Usage:
    from agentic_offense import OffenseAgent

    agent = OffenseAgent()
    reply = agent.chat("strike 85.203.45.37")
"""

from .agent import OffenseEngine
from .agent.engine import ToolCallEvent, OFFENSE_SYSTEM_PROMPT, create_legal_boundary_hook
from .config import Config
from .weapons import TOOLS, TOOL_MAP, execute_tool
from .weapons.powershell import run_powershell, run_recon, ps_history
from .weapons import ipp_weapons  # noqa: F401 — side-effect IPP registration
from .tools.api import ipp_execute, weapon_names, weapon_schemas

# ── Tier operation tools + dataset sub-tool (shared registry) ──
# Registers tier_run_once / tier_monitor / standard_tool /
# advanced_tool / db_query so the offense agent can operate the
# defense tiers and query the decentralized database.
try:
    import agentic_check.tier_tools  # noqa: F401
except Exception:
    pass

__version__ = "0.2.0"

# Convenience singleton (per-session state preserved across chat() calls)
_engine: OffenseEngine = None


class OffenseAgent:
    """Thin wrapper over OffenseEngine for portal / CLI / agent use."""

    def __init__(self, model: str = None):
        self.engine = OffenseEngine(model=model)

    def chat(self, message: str) -> str:
        return self.engine.chat(message)

    def reset(self) -> None:
        self.engine.reset()

    @property
    def tokens_used(self) -> int:
        return self.engine._session_tokens


def get_agent() -> OffenseAgent:
    """Return the shared (thread-safe by lock) agent instance."""
    global _engine
    if _engine is None:
        _engine = OffenseEngine()
    return _engine


def run_agent(message: str) -> str:
    """One-shot: create a fresh agent, run, return reply."""
    return OffenseAgent().chat(message)


# ── ACP registration (side-effect, decentralized) ───────────────
def _register_acp() -> None:
    """Register the offense agent in the shared AgentRegistry."""
    try:
        from ipp import get_agent_registry, AgentInfo
        reg = get_agent_registry()
        info = AgentInfo(
            engine_id="offense",
            name="Strike (ActiveCyberOffense)",
            description="DeepSeek-Flash counter-strike agent: block/sinkhole/"
                        "report/enrich/tarpit/PowerShell on confirmed attackers.",
            capabilities=["offense", "counter-strike", "powershell",
                          "block", "sinkhole", "report", "enrich", "tarpit"],
            model=Config.get_model(),
        )
        reg.register_agent(info, OffenseAgent, set_default=False)
    except Exception:
        pass  # ACP registration must never break import


_register_acp()


__all__ = [
    "OffenseAgent", "OffenseEngine", "ToolCallEvent", "OFFENSE_SYSTEM_PROMPT",
    "create_legal_boundary_hook",
    "Config", "TOOLS", "TOOL_MAP", "execute_tool",
    "run_powershell", "run_recon", "ps_history",
    "ipp_execute", "weapon_names", "weapon_schemas",
    "get_agent", "run_agent", "__version__",
]
