# 🛡️ Tiers — Three-Tier Defense Architecture (Documentation)

> **This folder is documentation only** — it contains no code, and lives
> inside `ui/` next to the aggregation module `ui/tiers/__init__.py`.
>
> The tier logic lives in the top-level packages:
> - **`standard_check/`** — Tier 1 package (tools + run_once + monitor)
> - **`agentic_check/`** — Tier 2 package (`runner.py` = 7-layer + LLM review)
> - **`advanced_check/`** — Tier 3 package (modules + tools + run_once + monitor)
>
> The dashboard aggregates them through **`ui/tiers/`** (`__init__.py`).
> The database runs as its own process in **`database/`**.

---

## The Three Tiers

| Tier | Package | What it does | Writes |
|------|---------|--------------|--------|
| **T1 Standard** | `standard_check/` | 5-layer hygiene scan (system, processes, network, posture, persistence) | `flag_level=1` |
| **T2 Agentic** | `agentic_check/runner.py` | 7-layer deep audit + **LLM-powered review** (DeepSeek) of L1 findings | `flag_level=2` |
| **T3 Advanced** | `advanced_check/` | 8 forensic modules + deep analysis of confirmed findings | `flag_level=3` |

## Flag-Level Progression

```
Standard Check → L1 (unreviewed)
     ↓
Agentic Check → L2 (LLM verdict: confirmed / false_positive)
     ↓
Advanced Check → L3 (PE analysis / threat intel / escalated)
```

Findings accumulate `tier_results` per tier in the SQLite database
(`database/findings.db`); the finding's `flag_level` is the max tier
that touched it, and the highest tier's status wins.

## Decentralized Execution

- **Each tool is its own script** (`standard_check/tools/*.py`,
  `advanced_check/tools/*.py`) — runnable as its own process.
- **One-Time button** enacts `standard_check/run_once.py` /
  `advanced_check/run_once.py` in their own process (spawning each tool
  as a subprocess).
- **Monitor button** enacts `standard_check/monitor.py` /
  `advanced_check/monitor.py` — a loop in its own process.
- **The database** runs in its own process (`python -m database.server`,
  SQLite + WAL → concurrent reads, serialized writes).
- **The agentic tier** (T2) is the IPP agent tier: it uses the standard
  tools, runs its own investigation, and can *operate* the tier tools
  and the dataset through the shared `ipp` ToolRegistry
  (`agentic_check/tier_tools.py`):
  - `tier_run_once` — run a whole tier
  - `tier_monitor` — start/stop continuous monitoring
  - `standard_tool` / `advanced_tool` — invoke a single tool script
  - `db_query` — query the dataset (the database as a sub-tool)

## Where the aggregation lives

`ui/tiers/__init__.py` re-exports the once/monitor/stop trio for the dashboard:

```python
from ui.tiers import standard_once, agentic_once, advanced_once
```

## Service Map

| Port | Service | Process |
|------|---------|---------|
| `127.0.0.1:8765` | Defense dashboard | `run_ui.py` |
| `127.0.0.2:8766` | Offense portal | `run_ui.py` (thread) |
| `127.0.0.1:8767` | Database RPC (SQLite) | `python -m database.server` |

See `database/README.md`, `standard_check/`, `advanced_check/`,
`agentic_check/README.md` for each package's details.
