# Kali Platform UI (PySide6)

The PySide6 desktop UI displays the Kali WSL cybersecurity platform. It
imports `_subsystem/kali_win_core/python/kali_core.py` directly in-process and
reflects the available Kali tools discovered by the C++ bridge. There is no
local HTTP server and no TypeScript/React frontend.

## Features

- **Methodologies tab** displaying the three executable methodology documents:
  - Reconnaissance standard (`_methodologies/reconnaissance_01/reconnaissance_standard.md`)
  - Attack 01 standard server/website (`_methodologies/Attack_01/attack_01_standard.md`)
  - Attack 02 advanced server/website (`_methodologies/Attack_02/attack_02_advanced.md`)

  The tab renders the markdown, shows the associated Python runner script and
  dry-run command, supports reloading, and can open the document in the
  default editor. The same methodologies drive the `reconnaissance`,
  `attack_01`, and `attack_02` agents in `cyber_agent/_loops`.
- **OWASP Resources tab** listing the 227 OWASP Vulnerable Web Applications
  Directory (VWAD) apps/labs plus the 5 openly hosted practice websites from
  [`_spear/owasp`](../../_spear/owasp/README.md), with search, collection
  filter, details panel and "Open selected URL" / "Open VWAD" buttons.
- Live core connection status and Kali system summary (distro, kernel, user,
  host, categories, tools found/available/installed).
- The 16 MITRE-aligned Kali tool categories created under `_tools`.
- Searchable and filterable tool table showing tool name, package, resolved
  command, installed/available status, platform category and description.
- Tool detail panel with the underlying Kali desktop `Exec` entry.
- Command runner that executes explicit commands inside Kali via the
  in-process `kali_core.run_command_text`.

## ARTEX Agent UI (`artex_ui.py`)

A second PySide6 window demonstrates the ARTEX-style agent loop from
`cyber_agent/_loops/artex_agent` and its dual-graph store from
`cyber_agent/_special_tools/artex_graph.py`:

- **Dual Graph** tab — `QGraphicsView` rendering of the exploration graph
  (goal / intent / fact / finding / hint with `spawns`, `yields` and `proves`
  edges) and the shared asset graph (root_domain / subdomain / ip / service /
  app / endpoint, colored by coverage: green = tested, red = has finding),
  with a node inspector showing edges, anchors, coverage and traces.
- **Todolist & Subagents** tab — durable planner todolist, node-scoped
  subagent selector/runner (`goal_agent`, `asset_agent`, `intent_agent`,
  `fact_agent`, `finding_agent`, `trace_agent`) and subagent run history.
- **Worker Traces** tab — search all worker/subagent traces
  (`search_all_worker_traces`) and inspect full execution steps.
- **Findings & Facts** tab — findings with severity/verification/evidence,
  facts, hints and uncovered directions.
- **Kali Tools (`_tools`)** tab — live tool inventory search using the same
  `kali_tools` layer the agents call.
- **Event Log** tab — engine events (planner wake-ups, worker execution,
  subagent work, graph changes).

Run buttons require the "Authorized lab/owned target" checkbox. The offline
"Run demo (offline)" button executes the deterministic end-to-end ARTEX loop
without LLM calls; "Run ARTEX (LLM)" uses the configured provider from
`IWS_IPP_LLM_backend/.env.json`.

```powershell
.\_representations\ui\run_artex_ui.ps1
.\_representations\ui\run_artex_ui.ps1 --smoke-test
```

Smoke test (offscreen, runs the offline demo and validates graphs, todolist,
subagents, trace search, findings and `_tools` search):

```powershell
$env:QT_QPA_PLATFORM = "offscreen"
.\.venv\Scripts\python.exe .\_representations\ui\artex_ui.py --smoke-test
```

## Run

Use the single project virtual environment at `cyber_security/.venv` (the only
`.venv` in this repository):

```powershell
.\.venv\Scripts\python.exe .\_representations\ui\kali_ui.py
```

Windows helper:

```powershell
.\_representations\ui\run_ui.ps1
```

Smoke test (offscreen, loads data directly from `kali_core`):

```powershell
$env:QT_QPA_PLATFORM = "offscreen"
.\.venv\Scripts\python.exe .\_representations\ui\kali_ui.py --smoke-test
```

## Files

- `kali_ui.py` — PySide6 main window (imports `kali_core` in-process).
- `artex_ui.py` — PySide6 ARTEX dual-graph agent demonstration UI.
- `run_artex_ui.ps1` — launcher for `artex_ui.py` using `.venv`.

The UI never invokes `kex`, Win-KeX or a VNC viewer; WSL/Kali management goes
through `kali_win_core` only.
