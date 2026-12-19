# ARTEX-style agent (`cyber_agent/_loops/artex_agent`)

An autonomous penetration-testing agent loop that replicates the ARTEX
architecture (dual graphs, event-driven planner/worker engine, durable attack
chains, shared worker traces and node-scoped subagents) **without** Docker,
PostgreSQL, or the AGPL-licensed source code. It reuses the existing OpenAI SDK
loop (`agent_loop.py`), LLM configuration (`llm_config.py`) and Kali `_tools`
layer (`kali_tools.py`) and runs tools inside the installed Kali WSL
distribution through `kali_win_core` in-process.

## The two graphs

The graph store lives in `cyber_agent/_special_tools/artex_graph.py`
(`ArtExGraphStore`, JSON persisted to `runtime/artex/tasks/<task-id>.json`):

| Graph | Answers | Nodes |
| --- | --- | --- |
| **Asset graph** (shared) | *What exists?* | `root_domain / subdomain / ip / service / app / endpoint` — parent-child links and dedup keys are computed by the program; agents submit raw observations. |
| **Exploration graph** (per task) | *What was tried, what it produced, and why?* | `goal / intent / fact / finding / hint` connected by `spawns / derived_from / yields / proves` edges. |

**Anchors** (`node_id -> [asset_id, ...]`) tie intents, facts, findings and
hints to concrete assets, powering the asset coverage ledger (`tested`,
`has_findings`). Every mutation emits an event and increments the graph version.

### Durable attack chains

The planner keeps a **todolist retained per task across wake-ups**. A chain is
recorded once with `record_todolist`; each step declares prerequisites evaluated
against the graph (`fact_contains`, `fact_id`, `any_fact`, `finding_exists`,
`asset_type`, `step_done`, `intent_done`, `goal_proven`, `all`, `any`). The
engine only dispatches the next step when its prerequisites are satisfied by
facts/findings (`ready_todo_steps` → intent).

### Shared worker memory

Every worker/subagent execution is recorded as a trace. Observations that never
became formal facts (error messages, response snippets, hidden parameters) stay
searchable by later workers and the planner:

- `search_all_worker_traces(query)`
- `list_worker_traces(intent_id?, worker_id?)`
- `get_worker_trace(trace_id)`

## The engine loop

```mermaid
flowchart LR
    G["Graph write-back\n(assets / facts / findings / hints)"] -->|any change wakes planner| P["Planner\nread exploration graph,\njudge goals, dispatch intents,\nrecord todolist, prove_goal"]
    P -->|intents / ready todo steps| W["Workers\nclaim one intent each,\nrun Kali _tools from _tools inventory,\nwrite back to both graphs, stop"]
    W --> G
    P -->|run_subagent| S["Node subagents\ngoal / asset / intent / fact /\nfinding / trace agent"]
    S --> G
    P -->|prove_goal (last goal)| D["Task done"]
```

Each round: planner wake-up → materialize ready todolist steps → workers claim
and execute intents (bounded concurrency) → automatic node subagents (bounded
budget) → repeat until `prove_goal` marks the last goal proven, the round cap is
hit, or no uncovered direction remains.

## Files

| File | Purpose |
| --- | --- |
| `engine.py` | `ArtexEngine` event-driven loop, `run_demo` (offline deterministic) and `run_artex` (LLM-driven); graph persistence. |
| `planner.py` | Planner system prompt + `run_planner_round` (OpenAI SDK loop) and `HeuristicPlanner`. |
| `worker.py` | Worker system prompt + `run_worker` (claims one intent, uses Kali `_tools`, writes back, stops) and `HeuristicWorker`. |
| `subagents.py` | Node-scoped subagent registry (`goal_agent`, `asset_agent`, `intent_agent`, `fact_agent`, `finding_agent`, `trace_agent`) + `run_graph_subagent`. |
| `tools.py` | OpenAI tool schemas and role-scoped dispatcher for graph operations, trace memory, subagent dispatch and Kali `_tools` discovery/execution. |
| `cli.py` | CLI implementation (also exposed via `cyber_agent/_loops/run_artex.py`). |
| `cyber_agent/_special_tools/artex_graph.py` | Thread-safe dual-graph store, anchors, durable todolist, worker traces, coverage ledger, JSON persistence. |
| `_representations/ui/artex_ui.py` | PySide6 special UI: graph visualization, todolist, subagent runs, trace search, findings, `_tools` search, event log. |

## Planner / worker / subagent tool sets

- **Planner**: `get_graph_state`, `get_asset_coverage`, `get_node_context`,
  `set_goals`, `add_intent`, `record_todolist`, `dispatch_todo_step`,
  `prove_goal`, `run_subagent`, trace search tools, read-only
  `list_kali_tools` / `list_kali_categories`.
- **Worker**: `get_intent_context`, `get_graph_state`, `get_node_context`,
  trace search tools, `list_kali_tools` / `list_kali_categories` /
  `run_kali_tool` / `run_kali_command`, write-back tools `add_asset`,
  `link_anchors`, `add_fact`, `add_finding`, `add_hint`, `record_observation`,
  `complete_intent`.
- **Subagents**: read/trace/Kali tools + write-back tools, plus role extras
  (`goal_agent`: `add_intent`, `record_todolist`, `dispatch_todo_step`,
  `prove_goal`; `finding_agent`: `update_finding`). Each is an independent
  OpenAI SDK loop scoped to one graph node.

### Node-scoped subagents

| Agent | Node types | Purpose |
| --- | --- | --- |
| `goal_agent` | goal | Decompose a goal into intents/todolist steps; judge proof. |
| `asset_agent` | asset (all types) | Enrich the asset graph (service → app → endpoint). |
| `intent_agent` | intent | Review execution, mine traces, fill missing write-backs. |
| `fact_agent` | fact | Verify facts and derive leads. |
| `finding_agent` | finding | Validate evidence and set `verification_status`. |
| `trace_agent` | goal/intent/fact/finding/hint | Mine shared worker traces and promote observations to facts/hints. |

The engine runs subagents automatically on unverified findings, goals without
intents, service assets without an app child, unreviewed facts and worker
traces, and the planner can also call `run_subagent` explicitly.

## Usage

```powershell
# Inspect subagents
.\.venv\Scripts\python.exe .\cyber_agent\_loops\run_artex.py --list-subagents

# Inspect the Kali _tools inventory the agents search
.\.venv\Scripts\python.exe .\cyber_agent\_loops\run_artex.py --list-tools --search nmap

# Dry run / config check (secrets redacted)
.\.venv\Scripts\python.exe .\cyber_agent\_loops\run_artex.py --demo --target http://127.0.0.1 --dry-run

# Deterministic offline demo (no LLM calls) — exercises the full loop
.\.venv\Scripts\python.exe .\cyber_agent\_loops\run_artex.py --demo --target http://127.0.0.1 --authorized-lab

# Demo that also tries a bounded live Kali tool call (nmap version/top ports)
.\.venv\Scripts\python.exe .\cyber_agent\_loops\run_artex.py --demo --target http://127.0.0.1 --authorized-lab --demo-live-tools

# LLM-driven run against an authorized lab target
.\.venv\Scripts\python.exe .\cyber_agent\_loops\run_artex.py "Enumerate http://127.0.0.1 and report evidence" --target http://127.0.0.1 --authorized-lab --max-rounds 6 --max-workers 2

# Save the final graph JSON to a specific path and print the result as JSON
.\.venv\Scripts\python.exe .\cyber_agent\_loops\run_artex.py --demo --target http://127.0.0.1 --authorized-lab --output .\runtime\artex\demo.json --json --include-graph
```

Python API:

```python
from cyber_agent._loops.artex_agent import ArtexEngine, run_demo

result = run_demo("Assess the authorized lab target", "http://127.0.0.1", persist=False)
print(result.final_answer)

engine = ArtexEngine("Assess http://127.0.0.1", "http://127.0.0.1", on_event=print)
result = engine.run()
print(engine.store.stats())
```

## UI

```powershell
.\.venv\Scripts\python.exe .\_representations\ui\artex_ui.py
.\.venv\Scripts\python.exe .\_representations\ui\artex_ui.py --smoke-test
```

The UI renders the exploration graph and asset graph with `QGraphicsView`,
inspectors, todolist, subagent runs, searchable worker traces, findings/facts,
the `_tools` inventory search and the engine event log.

## Safety and behavior notes

- Both CLI and UI require an explicit authorization confirmation
  (`--authorized-lab` / checkbox) before running.
- Workers only run available tools from the `_tools` inventory via
  `kali_tools`; prompts instruct bounded, rate-limited, non-destructive testing
  against the authorized target only. Tool output is framed as untrusted data.
- By default an LLM error falls back to the deterministic heuristic planner /
  worker / subagent so a run still completes; the engine emits an explicit
  `llm_fallback` event. Use `--no-fallback` to fail hard instead.
- This implementation intentionally omits ARTEX's Docker sandbox, PostgreSQL,
  MITM recording proxy, approval/interception gate, MCP servers and web UI.
