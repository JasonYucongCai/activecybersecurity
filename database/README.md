# 🗄️ database — Decentralized Database (combined package)

The database runs as **its own process** — SQLite behind a thread-safe
HTTP JSON-RPC endpoint on `127.0.0.1:8767`. This package owns BOTH the
code (server/client/schema) and the data (findings.db, findings.json,
history/).

## Concurrency — where the SQL actually runs

`database/server.py` uses SQLite **WAL** mode for real concurrency:

```
journal_mode=WAL               → readers never block the writer (and vice versa)
busy_timeout=5000              → wait up to 5s on a locked writer
thread-local connections       → each request thread gets its own read
                                 connection → UNLIMITED CONCURRENT READS
_write_lock + shared write     → writes serialized (SQLite single-writer);
  connection                     WAL lets readers proceed DURING a write
```

| Operation | Lock | Concurrent? |
|-----------|------|-------------|
| `get_findings` / `get_stats` / `get_full_state` / `get_monitor_status` | none (thread-local conn) | ✅ N readers at once |
| `upsert_finding` / `clear_all` / `update_system_state` | `_write_lock` | serialized among writers, readers continue |

Stress-verified: 8 parallel readers + 4 parallel writers, 2.5s, 0 errors.

## Auto-spawn

The client auto-spawns the server process on first use:

```python
python -m database.server              # run the server (own process)
from database import upsert_finding, get_findings, get_stats
```

## API (identical to legacy tiers/database.py)

- `upsert_finding(tier, category, key, flag_level, status, ...)`
- `get_findings(tier, flag_level, status, category)`
- `get_findings_by_tier(tier)`, `get_unreviewed(level)`, `clear_all()`
- `update_system_state(metrics)`, `get_system_state()`
- `get_stats()`, `get_full_state()`
- `save_monitor_status(tier, mode, results)`, `get_monitor_status()`
- `ensure_server()`, `shutdown_server()`, `rpc(method, params)`

## Schema

`findings` — one row per finding, `tier_results` as JSON (accumulates).
`system_state` — key/value header metrics. `monitor_status` — per-tier
continuous-monitoring state.

## Agents

The dataset is exposed to agents as the **`db_query` sub-tool** (IPP
BaseTool) plus the **tier operation tools** (`tier_run_once`,
`tier_monitor`, `standard_tool`, `advanced_tool`) — registered in the
shared `ipp` ToolRegistry by `agentic_check/tier_tools.py`.
