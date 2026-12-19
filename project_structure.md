# Project Structure (`cyber_security`)

This document maps the repository contents, the active Kali Windows
cybersecurity platform, the legacy local-remediation workbench, the
placeholder folders, and the runtime/configuration locations.

**Design constraints for the active platform:**

- UI is **PySide6** (`_representations/ui/kali_ui.py`) and imports the Python
  core in-process.
- **No local HTTP server** is started by the platform, UI, runners, or agents.
- **No TypeScript/React frontend** is used for the active platform (the older
  `cyber_security_representations/` browser assets are legacy and untouched).
- Agentic loops use the **OpenAI SDK** (`openai`) with provider/token settings
  loaded from `IWS_IPP_LLM_backend/.env.json` (gitignored, contains real keys).

## High-level architecture

```mermaid
flowchart TB
    UI["PySide6 UI\n_representations/ui/kali_ui.py"] -->|in-process import| CORE["Python core\n_subsystem/kali_win_core/python/kali_core.py"]
    AGENT["Agent loops\ncyber_agent/_loops"] -->|in-process import| CORE
    RUNNERS["Methodology runners\n_methodologies/*/run_*.py"] -->|in-process import| AGENT
    ORCH["Orchestrator loop\ncyber_agent/_loops/orchestrator_loop.py"] --> AGENT
    ARTEX["ARTEX-style loop\ncyber_agent/_loops/artex_agent"] --> AGENT
    ARTEX --> GRAPH["Dual-graph store\ncyber_agent/_special_tools/artex_graph.py"]
    ARTEXUI["PySide6 ARTEX UI\n_representations/ui/artex_ui.py"] --> ARTEX
    ARTEXUI --> GRAPH
    AGENT --> LLM["OpenAI SDK client\nIWS_IPP_LLM_backend/.env.json"]
    CORE -->|wsl.exe -d kali-linux -u pallas --| BRIDGE["C++ bridge\nkali_bridge"]
    BRIDGE --> KALI["Kali Linux WSL 2"]
    KALI --> TOOLS["Installed Kali tools\n+ /usr/share/applications"]
    CORE --> CATS["_tools/categories.json\n16 MITRE categories"]
    UI --> OWASP["_spear/owasp/owasp_resources.json"]
    UI --> METH["_methodologies/**/*.md"]
    AGENT --> METH
```

## Top-level tree

```text
cyber_security/
├── .git/
├── .gitignore
├── .venv/                              # single project virtualenv (gitignored)
├── .vscode/
│   └── settings.json                   # CMake sourceDirectory for the bridge
├── LICENSE
├── README.md                           # platform + legacy overview
├── SETUP_AND_OPERATION.md              # legacy Rust workbench setup/operation
├── cyber_security_arsenal.md           # legacy scope/workflow notes
├── previous_project_readme.md          # legacy construction record (Rust workbench)
├── project_structure.md                # this document
│
├── _subsystem/                         # ACTIVE platform backend
│   ├── .gitkeep
│   ├── kali_win_core/
│   │   ├── README.md
│   │   ├── cpp/
│   │   │   ├── kali_bridge.cpp         # native bridge (inventory + bounded exec)
│   │   │   ├── build_bridge.sh         # builds/installs bridge inside Kali
│   │   │   └── CMakeLists.txt
│   │   ├── python/
│   │   │   └── kali_core.py            # in-process Python core
│   │   └── tests/
│   │       └── test_core.py            # category mapping/filter unit tests
│   ├── system_start/
│   │   ├── README.md
│   │   └── start_kali.py               # starts the Kali WSL distribution
│   └── system_test/                    # empty (reserved)
│
├── _representations/                   # ACTIVE platform UI + optional legacy helper
│   ├── ui/
│   │   ├── kali_ui.py                  # PySide6 main window (3 tabs)
│   │   ├── artex_ui.py                 # PySide6 ARTEX dual-graph demo UI
│   │   ├── README.md
│   │   ├── requirements.txt            # PySide6>=6.7
│   │   ├── run_ui.ps1                  # launcher using .venv
│   │   ├── run_artex_ui.ps1            # launcher for artex_ui.py
│   │   ├── platform_ui.png
│   │   └── owasp_resources_tab.png
│   └── kex_win/                        # legacy Win-KeX helper (unused by platform)
│       ├── README.md
│       └── start_kex_win.py
│
├── _methodologies/                     # ACTIVE executable attack methodologies
│   ├── README.md
│   ├── reconnaissance_01/
│   │   ├── reconnaissance_standard.md
│   │   └── run_recon.py
│   ├── Attack_01/
│   │   ├── attack_01_standard.md
│   │   └── run_attack_01.py
│   └── Attack_02/
│       ├── attack_02_advanced.md
│       └── run_attack_02.py
│
├── cyber_agent/                        # ACTIVE agentic orchestration
│   ├── __init__.py
│   ├── _loops/
│   │   ├── __init__.py
│   │   ├── README.md
│   │   ├── agent_loop.py               # OpenAI SDK tool-calling loop
│   │   ├── kali_tools.py               # tool schemas + dispatcher over kali_core
│   │   ├── llm_config.py               # loads IWS_IPP_LLM_backend/.env.json
│   │   ├── methodology_agents.py       # reconnaissance/attack_01/attack_02 agents
│   │   ├── orchestrator_loop.py        # supervisor + auto Attack_01 pipeline
│   │   ├── run_agent.py                # CLI for single agent loop
│   │   ├── run_orchestrator.py         # CLI for orchestrator/pipeline
│   │   ├── run_artex.py                # CLI for ARTEX-style engine
│   │   └── artex_agent/                # ARTEX loop: engine/planner/worker/subagents/tools/cli
│   │       ├── README.md
│   │       ├── engine.py               # event-driven planner/worker/subagent loop
│   │       ├── planner.py              # planner loop + durable todolist + prove_goal
│   │       ├── worker.py               # one-intent worker loop + Kali _tools execution
│   │       ├── subagents.py            # node-scoped goal/asset/intent/fact/finding/trace agents
│   │       ├── tools.py                # graph + trace + Kali tool schemas/dispatcher
│   │       └── cli.py                  # command line interface
│   └── _special_tools/
│       ├── __init__.py
│       └── artex_graph.py              # thread-safe dual-graph store, anchors, todolist, traces
│
├── _tools/                             # ACTIVE Kali tool category inventory
│   ├── README.md
│   ├── categories.json                 # 16 MITRE-aligned category definitions
│   ├── 01_reconnaissance/
│   │   ├── README.md
│   │   ├── tools.json                  # generated live manifest
│   │   └── <tool>/README.md            # per-tool notes (where documented)
│   ├── 02_resource_development/
│   ├── 03_initial_access/
│   ├── 04_execution/
│   ├── 05_persistence/
│   ├── 06_privilege_escalation/
│   ├── 07_defense_evasion/
│   ├── 08_credential_access/
│   ├── 09_discovery/
│   ├── 10_lateral_movement/
│   ├── 11_collection/
│   ├── 12_command_and_control/
│   ├── 13_exfiltration/
│   ├── 14_impact/
│   ├── 15_forensics/
│   └── 16_services_and_other_tools/
│
├── _spear/                             # reference/registry data
│   ├── owasp/
│   │   ├── README.md
│   │   ├── owasp.txt                   # raw VWAD listing
│   │   ├── owasp_resources.json        # 227 apps + 5 hosted sites (UI source)
│   │   ├── owasp_resources.py          # generator/helper script
│   │   └── owasp_resources.cpp
│   └── testing_setup/                  # empty (reserved)
│
├── IWS_IPP_LLM_backend/                # LLM provider configuration/node
│   ├── ipp.node.json                   # IPP v0.3.1 node declaration
│   ├── .env.example.json               # provider/model template (no keys)
│   └── .env.json                       # REAL keys (gitignored, do not commit)
│
├── runtime/                            # gitignored runtime state
│   ├── inbox/
│   │   └── README.md                   # legacy local selector contract
│   └── artex/tasks/                    # persisted ARTEX dual-graph task JSON
│
├── build/                              # generated CMake output (gitignored)
│   ├── CMakeCache.txt
│   ├── kali_bridge.vcxproj / *.dir/
│   ├── ALL_BUILD.vcxproj / *.dir/
│   ├── ZERO_CHECK.vcxproj / *.dir/
│   ├── CMakeFiles/
│   └── kali_win_core_bridge.slnx
│
├── cyber_security_tools/               # LEGACY Rust defensive workbench CLI
│   ├── Cargo.toml                      # crate iws-cyber-security (nested workspace)
│   ├── Cargo.lock
│   ├── README.md
│   ├── src/
│   │   ├── main.rs                     # CLI commands (scan/compare/review/analyze-pe)
│   │   ├── lib.rs
│   │   ├── baseline.rs                 # baseline comparison
│   │   ├── ipp.rs                      # IPP validation + regression assertions
│   │   ├── pe.rs                       # bounded static PE parsing
│   │   ├── review.rs                   # comprehensive snapshot review
│   │   ├── scanner.rs                  # bounded directory inventory/hash
│   │   └── snapshot.rs                 # snapshot schema/types
│   └── tests/
│       └── fixtures/
│
├── cyber_security_source/              # LEGACY IPP + snapshot examples
│   ├── cyber_security.ipp.json
│   ├── cyber_security_snapshot.example.json
│   └── cyber_security_review_snapshot.example.json
│
├── cyber_security_methodologies/       # LEGACY defensive methodology doc
│   └── cyber_security_methodology.md
│
├── cyber_security_representations/     # LEGACY offline/browser assets
│   ├── cyber_security_dashboard.html / .js
│   ├── cyber_security_report_viewer.html / .js
│   ├── cyber_security_terminal.rs
│   ├── cyber_security-view.ts
│   └── screenshots/
│       ├── workbench.png
│       └── report-viewer.png
│
├── _shared_system_and_IPP/             # empty placeholder (.gitkeep)
├── _shared_system_and_IPP copy/        # empty placeholder (.gitkeep)
├── active_cyber_defense/               # empty placeholder (.gitkeep)
├── active_cyber_offense/               # empty placeholder (.gitkeep)
└── _source/                            # gitignored external reference checkouts
    ├── artex/                          # contains .git
    └── kali/                           # empty
```

## Component details

### 1. Kali core subsystem (`_subsystem/kali_win_core`)

| Path | Role |
| --- | --- |
| `cpp/kali_bridge.cpp` | Native bridge compiled and run inside Kali. Commands: `--version`, `--sysinfo`, `--tools` (parses Kali desktop entries and resolves executables), `--packages`, `--exec -- <argv...>` (explicit argv via `execvp`, bounded stdout/stderr 256 KiB). |
| `cpp/build_bridge.sh` | Build/install helper invoked over WSL; installs to `/home/pallas/.local/bin/kali_bridge`. |
| `cpp/CMakeLists.txt` | CMake build definition (used with `.vscode/settings.json` and `build/`). |
| `python/kali_core.py` | In-process Python core (stdlib only). Public API: `core_status`, `wsl_sysinfo`, `categories_payload`, `get_tools`, `run_command`, `run_command_text`, `refresh_core`, `write_manifests`, `start_wsl`, `windows_to_wsl_path`, `bridge_available`. |
| `tests/test_core.py` | Unit tests for category mapping, filtering, empty-command rejection, manifest export. |

`system_start/start_kali.py` starts the `kali-linux` WSL distribution without a
server or Win-KeX. `_representations/kex_win/` is retained only as a legacy
Win-KeX compatibility helper and is not invoked by the active UI.

### 2. PySide6 UI (`_representations/ui`)

`kali_ui.py` is a single-window PySide6 application with three tabs:

1. **Kali Tools** — 16 category sidebar, searchable tool table, tool detail
   panel, and command runner (calls `kali_core.run_command_text` in-process).
2. **OWASP Resources** — VWAD registry table from
   `_spear/owasp/owasp_resources.json` with search/collection filters and URL
   opening.
3. **Methodologies** — lists and renders the three methodology Markdown
   documents from `_methodologies/`, shows the runner path and a dry-run
   command, supports reload and opening the document locally.

Background calls use `ApiThread` (`QThread`), with an in-flight status-poll
guard and shutdown cleanup. `run_ui.ps1` launches the UI with
`.venv\Scripts\python.exe`. `--smoke-test` runs an offscreen self-check.

`artex_ui.py` is a separate PySide6 window for the ARTEX-style agent. It
renders the exploration graph and asset graph with `QGraphicsView`, and shows
the durable todolist, node-scoped subagent runs, searchable worker traces,
findings/facts, the `_tools` inventory search and the engine event log. It
runs the offline deterministic demo or the LLM engine in a background thread.
`run_artex_ui.ps1` launches it; `--smoke-test` runs an offscreen end-to-end
self-check (demo run, graph render, trace search, `_tools` search).

### 3. Methodologies (`_methodologies`)

| Document | Runner | Steps (selected) |
| --- | --- | --- |
| `reconnaissance_01/reconnaissance_standard.md` | `run_recon.py` | `dns_records`, `subdomains`, `whois`, `host_discovery`, `port_service_scan`, `web_fingerprint`, `tls_scan`, `web_content_discovery`, `web_param_discovery`, `web_vuln_scan` |
| `Attack_01/attack_01_standard.md` | `run_attack_01.py` | `fingerprint`, `content_discovery`, `web_vuln_scan`, `param_discovery`, `cms_vuln_scan`, `sqli_check`, `xss_check`, `command_injection_check`, `known_exploits` |
| `Attack_02/attack_02_advanced.md` | `run_attack_02.py` | `tls_scan`, `cve_web_scan`, `smb_enum`, `cms_vuln_scan`, `deep_sqli`, `command_injection_deep`, `password_spray`, `hydra_bruteforce`, `ad_bloodhound`, `hash_crack`, `msf_module`, `payload_generation` |

All runners execute tools through `cyber_agent._loops.kali_tools` (in-process),
require `--authorized-lab` to execute, support `--dry-run`, `--list-steps`,
`--step`, `--json`, `--output` (create-only), and per-command timeouts.

### 4. Agentic loops (`cyber_agent/_loops`)

| File | Purpose |
| --- | --- |
| `agent_loop.py` | `run_agent(...)` OpenAI SDK loop; supports `chat-completions` and `responses` API shapes, custom system prompt/tools/dispatcher, and event callbacks (`iteration`, `tool_call`, `tool_result`, `final`). |
| `kali_tools.py` | Resolves `_tools` entries (`list_tools`, `find_tool`, `run_tool`, `run_shell`, `list_categories`) and exposes OpenAI tool schemas: `list_kali_tools`, `run_kali_tool`, `run_kali_command`, `list_kali_categories`. |
| `llm_config.py` | `load_settings(...)` reads `IWS_IPP_LLM_backend/.env.json` (or `OPENAI_API_KEY`/`OPENAI_BASE_URL`/`OPENAI_MODEL`); API keys are excluded from `repr`/CLI output. |
| `methodology_agents.py` | Defines agents `reconnaissance`, `attack_01`, `attack_02`; loads each methodology `.md` into its system prompt; exposes `get_agent`, `list_agents`, `load_methodology`, `build_system_prompt`, `run_subagent`. |
| `orchestrator_loop.py` | `run_orchestrator(...)` supervisor loop with tools `call_reconnaissance_agent`, `call_attack_01_agent`, `call_attack_02_agent`; `auto_execute_attack_01(...)` runs recon → Attack_01 → Attack_02 and consolidates reports. |
| `run_agent.py` | CLI for one agent (`--list-tools`, `--show-config`, `--dry-run`, `--authorized-lab`, `--profile`, `--model`). |
| `run_orchestrator.py` | CLI for the orchestrator (`--auto-attack-01`, `--no-attack-02`, `--list-methodologies`, `--dry-run`, `--show-config`, `--authorized-lab`). |
| `run_artex.py` | CLI for the ARTEX-style engine (`--demo`, `--demo-live-tools`, `--list-subagents`, `--list-tools`, `--max-rounds`, `--max-workers`, `--max-iterations`, `--max-subagents`, `--no-subagents`, `--no-fallback`, `--json`, `--include-graph`, `--output`, `--authorized-lab`). |
| `artex_agent/` | ARTEX-style package: dual-graph planner/worker engine (`engine.py`), planner (`planner.py`), worker (`worker.py`), node subagents (`subagents.py`), tool schemas/dispatcher (`tools.py`), CLI (`cli.py`), README. Graph store is `cyber_agent/_special_tools/artex_graph.py`. |

### 5. Tool inventory (`_tools`)

- `categories.json` defines 16 MITRE ATT&CK-aligned categories with Kali
  category slugs and metapackages.
- Each `<NN_category>/` folder has `README.md`, a generated `tools.json`
  manifest, and per-tool `README.md` notes where present.
- Tools themselves live inside the Kali WSL distribution and are discovered
  live by the C++ bridge; `tools.json` is a cache/manifest exported by
  `kali_core.write_manifests()`.

### 6. LLM backend config (`IWS_IPP_LLM_backend`)

- `ipp.node.json` — IPP v0.3.1 node contract for the LLM backend.
- `.env.example.json` — provider/model template with no credentials.
- `.env.json` — real provider configuration with API keys (e.g. `deepseek` /
  `deepseek-flash`, Responses API). **Gitignored; never commit or print keys.**

### 7. Legacy Rust defensive workbench

Unchanged by the active Kali platform and kept as a standalone crate:

- `cyber_security_tools/` — Rust CLI (`validate-ipp`, `scan`, `compare`,
  `review`/`review-snapshot`/`run-once`, `analyze-pe`); own Cargo workspace and
  `Cargo.lock`.
- `cyber_security_source/` — IPP declaration and snapshot fixtures.
- `cyber_security_methodologies/cyber_security_methodology.md` — legacy
  defensive procedure/limitations.
- `cyber_security_representations/` — offline HTML/JS dashboard and viewer,
  Rust terminal renderer, TypeScript view definition, screenshots.
- `runtime/inbox/README.md` — legacy selector contract (not a live service).
- Root guides: `SETUP_AND_OPERATION.md`, `cyber_security_arsenal.md`,
  `previous_project_readme.md`.

### 8. Generated / local-only paths

| Path | Notes |
| --- | --- |
| `.venv/` | Single project venv (`PySide6`, `openai`). Gitignored. |
| `build/` | Generated CMake build output for the bridge. Gitignored. |
| `runtime/` | Runtime state (inbox docs). Gitignored. |
| `_source/` | External reference checkouts. Gitignored. |
| `IWS_IPP_LLM_backend/.env.json` | Real credentials. Gitignored. |
| `**/__pycache__/` | Python bytecode. Gitignored. |

## Common operations

```powershell
# Launch the PySide6 UI
.\_representations\ui\run_ui.ps1

# Launch the PySide6 ARTEX agent UI
.\_representations\ui\run_artex_ui.ps1

# UI smoke tests (offscreen)
$env:QT_QPA_PLATFORM = "offscreen"
.\.venv\Scripts\python.exe .\_representations\ui\kali_ui.py --smoke-test
.\.venv\Scripts\python.exe .\_representations\ui\artex_ui.py --smoke-test

# Core diagnostics
.\.venv\Scripts\python.exe .\_subsystem\kali_win_core\python\kali_core.py status
.\.venv\Scripts\python.exe .\_subsystem\kali_win_core\python\kali_core.py categories
.\.venv\Scripts\python.exe .\_subsystem\kali_win_core\python\kali_core.py tools --category 01_reconnaissance

# Core unit tests
.\.venv\Scripts\python.exe -m unittest discover -s _subsystem\kali_win_core\tests -v

# Methodology runners (dry run / authorized execution)
.\.venv\Scripts\python.exe .\_methodologies\reconnaissance_01\run_recon.py --target 127.0.0.1 --dry-run
.\.venv\Scripts\python.exe .\_methodologies\Attack_01\run_attack_01.py --target http://127.0.0.1 --dry-run
.\.venv\Scripts\python.exe .\_methodologies\Attack_02\run_attack_02.py --target 127.0.0.1 --dry-run

# Agent loops
.\.venv\Scripts\python.exe .\cyber_agent\_loops\run_agent.py --show-config
.\.venv\Scripts\python.exe .\cyber_agent\_loops\run_agent.py "Enumerate open TCP services on 127.0.0.1" --authorized-lab
.\.venv\Scripts\python.exe .\cyber_agent\_loops\run_orchestrator.py --list-methodologies
.\.venv\Scripts\python.exe .\cyber_agent\_loops\run_orchestrator.py "http://127.0.0.1" --authorized-lab --auto-attack-01
.\.venv\Scripts\python.exe .\cyber_agent\_loops\run_artex.py --list-subagents
.\.venv\Scripts\python.exe .\cyber_agent\_loops\run_artex.py --demo --target http://127.0.0.1 --authorized-lab
.\.venv\Scripts\python.exe .\cyber_agent\_loops\run_artex.py "Enumerate http://127.0.0.1" --target http://127.0.0.1 --authorized-lab

# Legacy Rust workbench (from cyber_security_tools)
cargo test --offline --locked
cargo run --offline --locked -- validate-ipp
```

## Where to add things

| Change | Location |
| --- | --- |
| New tool category mapping | `_tools/categories.json` + `_tools/<category>/README.md`; refresh manifests with `kali_core.py manifests` |
| New methodology document/runner | `_methodologies/<name>/`; register in `_methodologies/README.md` and `METHODOLOGY_DOCS` in `_representations/ui/kali_ui.py` |
| New methodology agent | `cyber_agent/_loops/methodology_agents.py` (`METHODOLOGY_AGENTS` + aliases) |
| New orchestrator tool | `cyber_agent/_loops/orchestrator_loop.py` (`ORCHESTRATOR_TOOLS`, `_TOOL_TO_AGENT`) |
| New agent tool (Kali function) | `cyber_agent/_loops/kali_tools.py` (`OPENAI_TOOLS` + `dispatch`) |
| New UI tab | `_representations/ui/kali_ui.py` (`_build_ui`, tab builder method) |
| ARTEX graph node / edge / todolist prereq | `cyber_agent/_special_tools/artex_graph.py` |
| ARTEX planner / worker / subagent behavior | `cyber_agent/_loops/artex_agent/planner.py`, `worker.py`, `subagents.py`, `engine.py` |
| ARTEX tool schema / dispatcher | `cyber_agent/_loops/artex_agent/tools.py` (`TOOL_SCHEMAS`, role tool lists, `dispatch`) |
| New native bridge capability | `_subsystem/kali_win_core/cpp/kali_bridge.cpp`, then rebuild via `cpp/build_bridge.sh` |

## Conventions and safety

- The platform never starts a local HTTP server and never invokes Win-KeX.
- Execution is always bounded (timeouts, clipped output, rate limits, wordlist
  caps) and runs as the configured Kali user via `wsl.exe`.
- CLIs and runners refuse execution without `--authorized-lab`; robots/UI never
  auto-execute commands without explicit operator action.
- Findings are heuristic evidence, not malware verdicts; authorization is
  required for any active testing.
