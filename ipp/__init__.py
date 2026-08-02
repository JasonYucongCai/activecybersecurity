"""
IPP — Information Processing Protocol (Unified Framework)
=========================================================
The core abstraction of the ActiveCyberDefense / ActiveCyberOffense
platforms, modeled after the IPP architecture described in
`assets/20260716 CSDN_Codex_Local_深度解析.md`:

    IPP = (Input, Compute, Output),  Φ : Input → Output

Every component — LLM provider, agent engine, tool, knowledge graph,
reference manager, sub-agent — is an IPP. The fundamental property is
**compositional closure**: if A and B are IPPs then B∘A is an IPP, so
arbitrary-depth composition (agent→tool→KG→reference) stays an IPP.

Peer protocols (all independent, equal IPPs composed through the
unified API layer):
    MCP  — Model Context Protocol   → external tools (tools/)
    ACP  — Agent Communication Protocol → sub-agents (agent/)
    KGP  — Knowledge Graph Protocol → facts/relations (knowledge/)
    RP   — Reference Protocol       → threat-intel references (reference/)
    LLM  — reasoning backend        → providers (LLMs/)

Conventions enforced across the platform:
  • every package exposes a single `api.py` as its public interface
  • registries are decentralized (side-effect registration, lazy query)
  • tool execution follows the 4-stage pipeline resolve→validate→prepare→invoke
"""

from .protocol import IPP, IPPInput, IPPOutput, compose
from .registries import Registry, EngineRegistry, ToolRegistry, get_engine_registry, get_tool_registry
from .pipeline import BaseTool, ToolResult, ToolContext, PreparedInvocation
from .hooks import HookSystem, HookContext, HookResult, create_content_policy_hook
from .context import ContextSummarizer, estimate_tokens
from .knowledge import KnowledgeGraphAPI, KGNode, KGEdge
from .agent import AgentRegistry, AgentInfo
from .reference import ReferenceManager, Reference
from . import api
from . import composition

__version__ = "0.2.0"

# Path-aware singletons come from the unified API layer.
get_knowledge_graph = api.get_knowledge_graph
get_reference_manager = api.get_reference_manager
get_agent_registry = api.get_agent_registry
get_hook_system = api.get_hook_system

__all__ = [
    "IPP", "IPPInput", "IPPOutput", "compose",
    "Registry", "EngineRegistry", "ToolRegistry",
    "get_engine_registry", "get_tool_registry",
    "BaseTool", "ToolResult", "ToolContext", "PreparedInvocation",
    "HookSystem", "HookContext", "HookResult", "create_content_policy_hook",
    "ContextSummarizer", "estimate_tokens",
    "KnowledgeGraphAPI", "KGNode", "KGEdge", "get_knowledge_graph",
    "AgentRegistry", "AgentInfo", "get_agent_registry",
    "ReferenceManager", "Reference", "get_reference_manager",
    "api", "__version__",
]
