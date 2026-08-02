# 🧬 IPP — Information Processing Protocol (Platform Framework)

The unified architectural core of ActiveCyberDefense / ActiveCyberOffense,
implementing the design in
[`assets/20260716 CSDN_Codex_Local_深度解析.md`](../assets/20260716%20CSDN_Codex_Local_深度解析.md).

## The abstraction

```
IPP = (Input, Compute, Output),  Φ : Input → Output
```

Every component — LLM provider, agent engine, tool, knowledge graph,
reference manager — is an IPP. The critical property is **compositional
closure**: if A and B are IPPs then `B ∘ A` is an IPP, so arbitrary-depth
pipelines (agent → tool → knowledge-graph → reference) stay a single IPP.

```python
from ipp import IPP, IPPInput, IPPOutput

class Doubler(IPP):
    name = "x2"
    def compute(self, inp):
        return IPPOutput(payload=(inp.payload or 0) * 2)

class Adder(IPP):
    name = "+1"
    def compute(self, inp):
        return IPPOutput(payload=(inp.payload or 0) + 1)

pipeline = Doubler() >> Adder()   # also an IPP
print(pipeline(IPPInput(payload=3)).payload)   # 7
```

## Peer protocols (independent, equal IPPs)

| Protocol | File | Role |
|----------|------|------|
| **MCP** | `registries.py` (ToolRegistry) | tool discovery + 4-stage dispatch |
| **ACP** | `agent.py` (AgentRegistry) | multi-agent registration, opaque capability cards |
| **KGP** | `knowledge.py` (KnowledgeGraphAPI) | directed graph, BFS, JSON persistence |
| **RP** | `reference.py` (ReferenceManager) | threat-intel reference search/store/export |
| **LLM** | `LLMs/` providers | reasoning backend (an IPP) |

All five compose through the unified decentralized API layer (`api.py`).

## Modules

| File | Contents |
|------|----------|
| `protocol.py` | `IPP`, `IPPInput`, `IPPOutput`, `Composition`, `compose()` |
| `registries.py` | `Registry`, `EngineRegistry` (ACP), `ToolRegistry` (MCP) |
| `pipeline.py` | `BaseTool` — 4-stage lifecycle: **resolve → validate → prepare → invoke** |
| `hooks.py` | `HookSystem` — 9 lifecycle events, short-circuit, content-policy hook |
| `context.py` | `ContextSummarizer` — 3-level progressive compaction |
| `knowledge.py` | KGP — nodes/edges/adjacency, BFS traversal, search, save/load |
| `agent.py` | ACP — agent cards, sub-agent lifecycle, discovery by capability |
| `reference.py` | RP — reference search/store/tag/export (JSON + BibTeX) |
| `composition.py` | cross-protocol composition endpoints |
| `api.py` | unified decentralized API layer + singleton accessors |

## How the platform uses it

- **`agentic_check/`** — defense agent. `CodexEngine` stays unchanged
  (backward-compat); `ipp_engine.py` adds HookSystem + ContextSummarizer +
  KGP audit; the 19 codex tools register as `BaseTool`s in the shared
  ToolRegistry; the agent registers in the ACP as `engine_id="defense"`.
- **`agentic_offense/`** — offense agent. `OffenseEngine` uses the
  HookSystem (legal-boundary hook), ContextSummarizer, and KGP recording
  natively. The 15 weapons are `BaseTool`s whose `prepare_invocation`
  stage gates dangerous ops (block/sinkhole/powershell) on approval.
- **`cyberoffensetools/`** — counter-strike toolkit. The 11 strike tools
  are `BaseTool`s in the ToolRegistry; `StrikeEngine` records every action
  into the KGP; `tools/api.py` is the package's unified public interface.

## Tool lifecycle (all tools everywhere)

```
args ─▶ resolve ─▶ validate ─▶ prepare ─▶ invoke ─▶ ToolResult
          │           │           │          │
        fix args   schema      approval     side effects
        (idempot.)  errors      gate        (isolated)
```

Every stage is exception-isolated; validation errors are structured so the
LLM can parse them and retry.

## Usage

```python
from ipp import get_tool_registry, get_agent_registry, get_knowledge_graph
from ipp.composition import platform_compose

platform_compose()   # findings → KG → references → status

reg = get_tool_registry()
reg.execute("enrich", {"target": "85.203.45.37"})   # 4-stage pipeline

agents = get_agent_registry().discover("counter-strike")   # ACP discovery
```

## Persistence

- `database/knowledge_graph.json` — KGP graph
- `database/references.json` — RP references
- `database/findings.json` — defense findings (source of truth)
