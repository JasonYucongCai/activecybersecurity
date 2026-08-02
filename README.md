# 🛡️ Active Cybersecurity Defense System

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![Windows](https://img.shields.io/badge/platform-Windows-0078D6.svg)](https://www.microsoft.com/windows)
[![DeepSeek V4](https://img.shields.io/badge/LLM-DeepSeek_V4-6C47FF.svg)](https://platform.deepseek.com)
[![SQLite](https://img.shields.io/badge/db-SQLite_WAL-003B57.svg)](https://www.sqlite.org/)

**Three-Tier Windows Endpoint Detection & Response Framework with Live Web UI**

A modular cybersecurity assessment platform that scales from a quick 2-minute daily hygiene check to a full AI-powered, multi-module defense analysis with a decentralized cross-tier database, IPP agent framework, LLM-powered threat review, streaming agent chat, and a legal active-defense counter-strike wing.

---

![Dashboard Screenshot](assets/dashboard_v7_screenshot.png)

*ActiveCyberDefense Live Dashboard — System Header, Risk Bar, Action Cards, Streaming Agentic Chat, Unified Findings Table, Tabbed Detail Panels + Offense Portal Tab*

---

## 📋 Table of Contents

- [🚀 Quick Start](#-quick-start)
- [🏗️ Architecture](#%EF%B8%8F-architecture)
- [🔬 How It Works](#-how-it-works)
- [📁 Project Structure](#-project-structure)
- [📊 Tier Comparison](#-tier-comparison)
- [🤖 Agents](#-agents)
- [🔑 API Configuration](#-api-configuration)
- [📦 Requirements](#-requirements)
- [🧪 Usage Examples](#-usage-examples)
- [📓 Notebooks](#-notebooks)
- [📝 Session Log](#-session-log)

---

## 🚀 Quick Start

```powershell
pip install -r requirements.txt
python run_ui.py
```

Opens the browser at `http://127.0.0.1:8765` with a live SPA dashboard.
`run_ui.py` auto-starts three services:

| Service | Address | Role |
|---------|---------|------|
| 🛡️ Defense dashboard | `http://127.0.0.1:8765` | main SPA — tiers, chat, findings |
| ⚔️ Offense portal | `http://127.0.0.2:8766` | counter-strike portal (embedded tab) |
| 🗄️ Database server | `http://127.0.0.1:8767` | decentralized SQLite (WAL, own process) |

### Dashboard Layout

| Row | Content |
|-----|---------|
| 1 | System header — hostname, CPU cores, RAM, disk usage, boot time |
| 2 | Risk bar — HIGH/MEDIUM/LOW badge, flag count, DB stats, Clear button |
| 3 | Action cards — 3 tier cards with One-Time Check + Continuous Monitor |
| 4 | **Streaming Agentic Chat** — foldable agent process: thinking · messages · tools → final markdown answer |
| 5 | Unified Findings Table — 3-column cross-tier flag progression |
| 6 | Tabbed Detail Panels — tier-specific deep-dive results |
| 7 | Top-level tabs — `🛡️ activecyberdefense` / `⚔️ activecyberoffense` |

---

## 🏗️ Architecture

```
┌──────────────────────────────────────────────────────────────┐
│  🧬 ipp/  ← INFORMATION PROCESSING PROTOCOL (v0.2)          │
│  Unified abstraction: every component is IPP=(Input,Compute, │
│  Output). Peer protocols MCP/ACP/KGP/RP compose through the  │
│  decentralized API layer. Registries: EngineRegistry,        │
│  ToolRegistry. Tool pipeline: resolve→validate→prepare→invoke│
├──────────────────────────────────────────────────────────────┤
│  🤖 agentic_check/  ← DEFENSE AGENT (IPP-wrapped)            │
│  CodexEngine + hooks + context summarizer + 23 tools         │
│  (db_query · review_top_threats · standard_tool ·            │
│   advanced_tool · ps_recon · ps_history · read/search/grep)  │
│  Registers in ACP as engine_id="defense"                     │
├──────────────────────────────────────────────────────────────┤
│  ⚔️ agentic_offense/ ← OFFENSE AGENT (IPP-native)            │
│  OffenseEngine + legal-boundary HookSystem + 15 BaseWeapons  │
│  (enrich · block · sinkhole · report · tarpit · full_strike  │
│   · powershell · local_recon · list_targets · …)             │
│  Registers in ACP as engine_id="offense"                     │
├──────────────────────────────────────────────────────────────┤
│  🛡️ cyberoffensetools/  ← COUNTER-STRIKE TOOLKIT (IPP)       │
│  StrikeEngine + KGP strike recording + offense portal        │
├───────────────────────────┬──────────────────────────────────┤
│  🛡️ standard_check/       │  🚀 advanced_check/               │
│  TOOL: Quick 5-layer scan │  TOOL: 8 forensic/AI modules    │
│  ~2 min, flag_level=1     │  ~5-10 min, flag_level=3         │
├───────────────────────────┴──────────────────────────────────┤
│  🗄️ database/  ← DECENTRALIZED DB (OWN PROCESS, WAL)         │
│  SQLite server @ 127.0.0.1:8767 · thread-local reads =       │
│  concurrent · serialized writes · findings.json export ·    │
│  auto-spawns on first use (database/client.py)               │
└──────────────────────────────────────────────────────────────┘
```

### IPP (Information Processing Protocol) — v0.2

Every component in the platform is modeled as an information transform
`IPP = (Input, Compute, Output)`. The key property is **compositional
closure** — `B∘A` is itself an IPP — so agent→tool→knowledge-graph→
reference pipelines stay uniform at any depth. See `ipp/README.md` and
`assets/20260716 CSDN_Codex_Local_深度解析.md` for the full design.

| Protocol | Where | Role |
|----------|-------|------|
| **MCP** | `ipp/registries.py` (ToolRegistry) | tool discovery + 4-stage dispatch |
| **ACP** | `ipp/agent.py` (AgentRegistry) | multi-agent registration (`defense`/`offense`) |
| **KGP** | `ipp/knowledge.py` | findings/strikes graph, BFS, JSON persistence |
| **RP** | `ipp/reference.py` | threat-intel reference store/export |
| **LLM** | `agentic_*/LLMs/` providers | reasoning backend (DeepSeek) |

Tool lifecycle everywhere: `resolve → validate → prepare → invoke`.
Dangerous tools (block/sinkhole/powershell) are gated at the `prepare`
stage on user approval. The portal exposes the aggregate state at
`GET http://127.0.0.2:8766/api/ipp`.

### Decentralized Database (own process, parallel SQL)

The findings store runs as its **own SQLite server process** — every tier
tool, agent, and portal talks to it over HTTP JSON-RPC:

- **WAL mode** — readers and writer never block each other
- **thread-local read connections** — unlimited concurrent reads
- **serialized writes** via a shared connection + lock
- **auto-spawn** — `database/client.py` starts the server if absent
- **legacy export** — every write also mirrors `database/findings.json`

Verified: 8 concurrent readers + 4 writers in ~2.5 s with 0 errors.

### Cross-Tier Data Flow

```
Standard Check -> writes L1 findings to shared database
        |
        v
Agentic Check -> reads L1, sends to DeepSeek V4 for review
        |
        v
LLM returns: false_positive (cleared) or confirmed (escalated)
        |
        v
Database updated at flag_level=2
        |
        v
Advanced Check -> reads L2 confirmed, PE analysis + threat intel
        |
        v
Database updated at flag_level=3 (analyzed / escalated)
```

### LLM Integration

| Component | Location | Role |
|-----------|----------|------|
| DeepSeek V4 Provider | `agentic_check/LLMs/deepseek/provider.py` | OpenAI SDK wrapper (1M context, 384K output, thinking mode) |
| Codex Agent Engine | `agentic_check/codex_agent/engine.py` | 23-tool autonomous agent loop ("Aegis" defense agent) |
| Codex Tools | `agentic_check/codex_tool/tools.py` | read-only file/search + tier tools + PowerShell recon |
| Offense Agent | `agentic_offense/agent/engine.py` | DeepSeek **Flash** counter-strike agent ("Strike") |
| Grok Provider | `agentic_check/LLMs/grok/provider.py` | xAI API fallback (disabled by default) |
| Config Bridge | `agentic_check/config.py` | Centralized .env loader for all LLM modules |

### Streaming Agent Chat (live activity, ChatGPT/Copilot-style)

Both portals stream the agent's **entire process live** instead of showing a
sudden final answer. `ui/agent_stream.py` runs the agent's `chat_stream()`
generator in a background thread and exposes pollable job events:

```
POST /api/agent/start   {"message": "..."}  → {"job_id": "..."}
GET  /api/agent/events  ?job_id=...&since=N → {since, events, done, reply}
```

The UI renders ONE foldable **agent-process** container:

```
───────────────────────────────────────────────   ← foldable ▾
💭 Thinking (foldable)          ← DeepSeek thinking mode
📝 message …                   ← interim preamble
⚙️ tool call → result ✓/✗      ← each tool foldable
💭 Thinking …                  ← next round
───────────────────────────────────────────────   ← auto-folds on done
**Final answer (rendered markdown)**               ← normal message below
```

Final answers are rendered with a lightweight **markdown renderer**
(headings, tables, code, bold, lists) — no raw `|`/`**` markup.

The defense agent is **read-only** (`write_file`/`apply_patch` disabled)
and the offense agent's weapons are **approval-gated** with a strict legal
boundary hook (no hacking-back).

---

## 🔬 How It Works

### Tier 1: Standard Check (Quick Scan)

5-layer hygiene assessment. Writes findings at **flag_level=1** to shared database.

| Layer | What It Checks | Technology |
|-------|---------------|-----------|
| 1 | System Baseline | `psutil` — CPU, RAM, disk usage, boot time, network interfaces |
| 2 | Process Review | Flags: execution from temp paths, suspicious names, encoded PowerShell |
| 3 | Network Review | Flags: sensitive listening ports, public remote endpoints |
| 4 | Security Posture | PowerShell — Windows Defender status, firewall profiles |
| 5 | Persistence Audit | Registry Run/RunOnce keys, startup folders |

### Tier 2: Agentic Check (Deep Audit + LLM Review)

9-layer deep-dive extending Standard layers. Uses **LLM-powered review**
instead of hardcoded rules, plus **PowerShell-powered deep recon**.

1. Standard 5 layers execute and write L1 findings
2. Findings are batched (5 at a time) and sent to DeepSeek V4 with process/network/registry context
3. The LLM returns verdicts: `false_positive` or `confirmed` with specific reasons
4. Example: *"ksdeui.exe -hidden" → FALSE_POSITIVE: Kaspersky VPN uses -hidden legitimately*
5. Database updated at **flag_level=2**

| Extended Layer | What It Checks |
|---------------|---------------|
| 6 | DLL Integrity — critical process DLL verification (lsass/winlogon/svchost/explorer/csrss) |
| 7 | Security Events — Windows Event IDs 4625/4624/4720 |
| 8 | Installed Programs Audit — 64-bit + WOW6432Node registry |
| 9 | PowerShell Deep Recon — suspicious PS, Defender status, scheduled tasks, persistence, critical DLLs, DNS cache |

### Tier 3: Advanced Check (Forensic Deep Analysis)

8 forensic modules. Reads **confirmed** (L2) findings, upgrades to **flag_level=3**.

| Module | Key Technique |
|--------|-------------|
| Statistical Anomaly | Z-score, Mahalanobis distance from historical baselines |
| MITRE Mapper | 100+ ATT&CK technique patterns across 12 tactics |
| Memory Forensics | Cross-view process scan (psutil vs WMI vs kernel) |
| Sigma Engine | 8 built-in detection rules; export to Splunk/Elastic/Sentinel |
| PE Analyzer | Section entropy, suspicious imports, packing detection |
| Threat Intelligence | VirusTotal (70+ engines) + AbuseIPDB + AlienVault OTX |
| DeepSeek API | LLM triage, batch review, cross-finding correlation |
| ETW Consumer | Kernel event tracing + Sysmon log parsing |

---

## 📁 Project Structure

```
activecybersecurity/
├── run_ui.py                         ← MAIN ENTRY: Live web server + SPA dashboard
├── requirements.txt                  ← Python dependencies with license annotations
├── README.md                         ← This file
├── .gitignore                        ← excludes DB data, logs, outputs (source tracked)
├── assets/                           ← Screenshots, notebooks, static assets
│   ├── dashboard_v7_screenshot.png
│   └── ActiveCybersecurityPlatform.ipynb   ← full platform guide (Mermaid)
│
├── database/                         ← 🗄️ DECENTRALIZED DB (own process, WAL)
│   ├── server.py                     ← SQLite server @ 127.0.0.1:8767 (concurrent reads/writes)
│   ├── client.py                     ← auto-spawn client + JSON-RPC API
│   ├── schema.py                     ← tables: findings, system_state, monitor_status
│   ├── patterns.py                   ← shared patterns (suspicious names, ports, .env loader)
│   ├── tiers.py                      ← tier operation facade
│   └── *.db / *.json / history/      ← RUNTIME DATA (gitignored)
│
├── ui/                               ← 🖥️ UI LAYER
│   ├── agent_stream.py               ← streaming agent jobs (background thread + polling)
│   ├── tiers/__init__.py             ← aggregates standard/agentic/advanced once+monitor+stop
│   ├── components/                   ← StatusPanel · TierLauncher · ConfigEditor · ReportViewer
│   └── README.md
│
├── standard_check/                   ← 🛡️ TIER 1 (own processes)
│   ├── run_once.py                   ← One-Time button → own process
│   ├── monitor.py                    ← Monitor button → own process
│   └── tools/                        ← 5 standalone scripts (JSON-out)
│
├── agentic_check/                    ← 🤖 DEFENSE AGENT (Tier 2, IPP-wrapped)
│   ├── codex_agent/engine.py         ← "Aegis" 23-tool agent loop (thinking, streaming)
│   ├── codex_tool/tools.py           ← flat tool implementations + dispatch
│   ├── codex_tool/ipp_tools.py       ← IPP BaseTools (4-stage pipeline)
│   ├── tier_tools.py                 ← tier/db/ps-recon tools
│   ├── runner.py                     ← 9-layer agentic check + LLM review
│   ├── powershell.py                 ← defense PowerShell recon (15 snippets, guardrails)
│   ├── ipp_engine.py                 ← IPP wrapper (hooks, KGP, ACP "defense")
│   ├── LLMs/                         ← .env + deepseek/grok providers
│   └── scan_*.ps1                    ← deep-scan scripts
│
├── agentic_offense/                  ← ⚔️ OFFENSE AGENT (IPP-native)
│   ├── agent/engine.py               ← "Strike" loop + legal-boundary hook
│   ├── weapons/                      ← 15 approval-gated weapons + powershell.py
│   ├── LLMs/deepseek/provider.py     ← DeepSeek FLASH
│   └── config.py                     ← offense config
│
├── cyberoffensetools/                ← 🛡️ COUNTER-STRIKE TOOLKIT
│   ├── server.py                     ← offense portal @ 127.0.0.2:8766
│   ├── engine.py                     ← StrikeEngine + audit log + KGP recording
│   └── tools/                        ← blocklist · sinkhole · abuse_report · osint · tarpit
│
├── advanced_check/                   ← 🚀 TIER 3 (8 forensic modules)
│   ├── run_once.py                   ← One-Time button → own process
│   ├── monitor.py                    ← Monitor button → own process
│   ├── modules/                      ← statistical_anomaly · mitre_mapper · memory_forensics
│   │                                    sigma_engine · pe_analyzer · threat_intel ·
│   │                                    deepseek_agent · etw_consumer
│   ├── tools/                        ← 9 standalone wrapper scripts (JSON-out)
│   └── config/yara_rules/            ← production YARA rules
│
├── ipp/                              ← 🧬 IPP FRAMEWORK (v0.2)
│   ├── protocol.py                   ← IPP=(Input,Compute,Output), composition
│   ├── registries.py                 ← EngineRegistry (ACP) + ToolRegistry (MCP)
│   ├── pipeline.py                   ← BaseTool: resolve→validate→prepare→invoke
│   ├── hooks.py                      ← HookSystem (9 lifecycle events)
│   ├── context.py                    ← ContextSummarizer (3-level compaction)
│   ├── knowledge.py                  ← KGP: graph + BFS + persistence
│   ├── agent.py                      ← ACP: multi-agent registry
│   ├── reference.py                  ← RP: threat-intel references
│   ├── composition.py                ← cross-protocol composition
│   └── api.py                        ← unified decentralized API layer
│
└── standard_check_and_defense/       ← legacy notebook + PS1 scripts
```

---

## 🤖 Agents

Two IPP-registered agents power the platform — **Aegis** (defense) and
**Strike** (offense).

### 🛡️ Aegis — Defense Agent (agentic_check)

| | |
|---|---|
| **Model** | DeepSeek `deepseek-v4-pro` (thinking mode, 1M context) |
| **Goal** | investigate, triage findings, advise the operator |
| **Mode** | **read-only** — `write_file` / `apply_patch` disabled |
| **Tools (23)** | `db_query` · `review_top_threats` · `standard_tool` · `advanced_tool` · `ps_recon` (15 snippets) · `ps_history` · `read_file` · `search_files` · `grep_search` · `list_directory` · `view_image` · `web_search` · `current_time` · `plan` · `memory_read/write` · `spawn/wait/list/cancel_agent` · `send_notification` · `request_user_input` |
| **Streaming** | thinking + tools + final answer streamed live (foldable) |

The defense agent can run any standard/advanced check module, query the
decentralized database, run read-only PowerShell recon (firewall, Defender,
processes, persistence, event logs), and review top threats — all without
ever modifying the host.

### ⚔️ Strike — Offense Agent (agentic_offense)

| | |
|---|---|
| **Model** | DeepSeek **`deepseek-v4-flash`** (fast, decisive) |
| **Goal** | execute legal counter-strikes on confirmed attackers |
| **Mode** | approval-gated weapons + legal-boundary hook |
| **Weapons (15)** | `enrich` · `block` · `unblock` · `sinkhole` · `unsinkhole` · `report` · `contact` · `tarpit_start` · `tarpit_stop` · `full_strike` · `list_targets` · `status` · `powershell` · `local_recon` · `ps_history` |
| **PowerShell** | first-class `powershell` weapon (guardrails + audit log) |
| **Streaming** | same foldable live process as the defense agent |

| | agentic_check (defense) | agentic_offense (offense) |
|---|---|---|
| **Model** | DeepSeek `deepseek-v4-pro` | DeepSeek **`deepseek-v4-flash`** (fast) |
| **Goal** | audit + LLM review of findings | execute counter-strikes on confirmed attackers |
| **Tools** | 23 read-only tools | 15 counter-strike weapons |
| **PowerShell** | read-only recon (`ps_recon`) | first-class `powershell` weapon |
| **System prompt** | Aegis: security analyst | Strike: legal active-defense agent |
| **File writes** | disabled | n/a (weapons only) |

Key offense capabilities:

- **PowerShell execution** — `weapons/powershell.py` runs any PS script on
  this host (timeout, UTF-8-safe decode, deny-list guardrails, full audit log
  in `logs/powershell_history.log`).
- **Local recon** — built-in snippets: processes, network, listeners,
  firewall, services, DNS cache, hosts, suspicious encoded PowerShell.
- **Weapons** — full_strike, enrich, block, sinkhole, report, contact,
  tarpit, list_targets, status — all wired to `cyberoffensetools`.
- **Portal chat** — the activecyberoffense portal has an **Agentic Offense
  Chat** panel (`POST /api/agent`) to command the agent from the dashboard.

```powershell
python -m agentic_offense "strike 85.203.45.37"   # CLI
```

> ⚖️ Legal boundary (same as cyberoffensetools): acts only on this host
> (firewall/hosts/processes) and public passive APIs. No scanning or
> exploitation of third-party systems.

---

## ⚔️ ActiveCyberOffense — Counter-Strike Tab

The dashboard has a **second top-level tab** next to `🛡️ activecyberdefense`:

```
🛡️ activecyberdefense   ⚔️ activecyberoffense
```

Clicking **⚔️ activecyberoffense** embeds a portal to **`http://127.0.0.2:8766`**
(served by `cyberoffensetools/server.py`, auto-started with `run_ui.py`).
When a defense tier confirms an attacker (e.g. brute-forcing IP or phishing
domain), the portal offers **one-click counter-strikes**:

| Action | Effect |
|--------|--------|
| 🧨 **FULL COUNTER-STRIKE** | Enrich → Firewall block → DNS sinkhole (if domain) → abuse report |
| 🔍 Enrich | Passive OSINT — RDAP/whois, ASN, DNS, Shodan, GreyNoise |
| 🚫 Block IP | Windows Firewall inbound block of attacker IP/CIDR |
| 🌀 Sinkhole | Redirect attacker domain → 0.0.0.0 in hosts file |
| 📧 Abuse Report | Formal report generated for attacker's ISP/CERT |
| 🪤 Tarpit | Local deception listener that stalls attacker connections |

**Attacker targets are pulled live from the shared `database/findings.json`**
— confirmed network findings appear in the portal's target table with a
`💥 STRIKE` button.

> ⚖️ **Legal boundary:** the toolkit is **legal active-defense only** — it
> blocks/sinkholes/reports/deceives on your own system and uses public OSINT.
> It does **not** hack back: no scanning, exploitation, or disruption of
> third-party systems (illegal under CFAA / Computer Misuse Act etc.).
> See `cyberoffensetools/README.md`. Admin rights are required for
> firewall-block and hosts-file actions.

```powershell
pip install -r cyberoffensetools/requirements.txt   # permissive-licensed deps
python run_ui.py                                    # starts both portals
```

---

## 📊 Tier Comparison

| Feature | Standard (T1) | Agentic (T2) | Advanced (T3) |
|---------|:---:|:---:|:---:|
| **Time to run** | ~2 min | ~5 min | ~10 min |
| **System Baseline** | Yes | Yes | Yes + Statistical z-score |
| **Process Analysis** | psutil | + Authenticode | + PE Deep + MITRE |
| **Network Analysis** | psutil | + DNS/HOSTS/Proxy | + Threat Intel |
| **Persistence Check** | Run Keys | + WMI/IFEO/LSA | + 15 YARA Rules |
| **DLL Integrity** | — | SHA-256 Hash | + PE Section Entropy |
| **Baseline Diffing** | — | JSON Diff | Statistical Deviation |
| **Memory Forensics** | — | — | Injection / Hollowing |
| **ETW Kernel Tracing** | — | — | Kernel + Sysmon |
| **MITRE ATT&CK** | — | — | 100+ Patterns |
| **Threat Intelligence** | — | — | VT + OTX + AbuseIPDB |
| **LLM-Powered Review** | — | DeepSeek V4 | — |
| **AI Triage** | — | — | DeepSeek V4 |
| **Sigma/SIEM Export** | — | — | Auto-Generated Rules |
| **Cross-Tier DB** | — | Shared Database | Deep Analysis |
| **Continuous Monitoring** | Yes | Yes | Yes |

---

## 🔑 API Configuration

All API keys in **one file**: `agentic_check/LLMs/.env`

| Key | Provider | Free Tier | Purpose |
|-----|----------|-----------|---------|
| `DEEPSEEK_API_KEY` | [DeepSeek](https://platform.deepseek.com) | — | LLM review + AI triage |
| `DEEPSEEK_MODEL` | DeepSeek | — | `deepseek-v4-pro` or `deepseek-v4-flash` |
| `DEEPSEEK_BASE_URL` | DeepSeek | — | `https://api.deepseek.com` |
| `DEEPSEEK_MAX_TOKENS` | DeepSeek | — | 384000 (hard limit; context: 1M) |
| `VIRUSTOTAL_API_KEY` | [VirusTotal](https://virustotal.com) | 500/day | File/IP/domain reputation |
| `ABUSEIPDB_API_KEY` | [AbuseIPDB](https://abuseipdb.com) | 1000/day | IP abuse confidence |
| `OTX_API_KEY` | [AlienVault OTX](https://otx.alienvault.com) | Unlimited | Threat pulse correlation |

---

## 📦 Requirements

All open-source permissive: BSD-3-Clause, Apache-2.0, MIT, PSF-based.

`pip install -r requirements.txt`

---

## 🧪 Usage Examples

```python
# Tier entry points are aggregated by ui.tiers (each spawns its own process)
from ui.tiers import standard_once, agentic_once, advanced_once

# One-time intensive checks (each spawns its own process)
results = standard_once()   # standard_check/run_once.py, writes L1
results = agentic_once()    # agentic_check/runner.py + LLM review, writes L2
results = advanced_once()   # advanced_check/run_once.py, writes L3

# Continuous monitoring (each spawns its own process)
from ui.tiers import standard_monitor
thread = standard_monitor(interval_seconds=60)

# Database queries (decentralized SQLite — own process @ 127.0.0.1:8767)
from database import get_findings, get_stats, ensure_server
ensure_server()            # auto-spawns the DB server if not running
stats = get_stats()        # {total: ..., by_level: {...}, ...}

# Streaming agent chat (programmatic)
from ui import agent_stream
job = agent_stream.start(agent_stream.defense_chat_factory("review top threats"))
# ... poll job.snapshot(since) for live events ...
```

---

## 📓 Notebooks

Jupyter notebooks are **pure documentation** (markdown + Mermaid diagrams).

| Notebook | Location | Content |
|----------|----------|---------|
| **ActiveCybersecurityPlatform** | `assets/ActiveCybersecurityPlatform.ipynb` | ⭐ The full platform guide — process/thread topology, DB concurrency, three-tier flow, IPP, agents, offense, UI, data flow |
| DeepSecurity_Baseline_Analysis | `agentic_check/` | Defense agent architecture |
| Advanced_ActiveCyber_Defense | `advanced_check/` | Forensic modules guide |
| ActiveCybersecurity_Defense_Check | `standard_check_and_defense/` | Standard tier guide |
| Codex_Local_Analysis | `assets/` | IPP reference analysis |

All code lives in the top-level packages (`standard_check/`, `agentic_check/`,
`advanced_check/`, `database/`, `ipp/`, `cyberoffensetools/`,
`agentic_offense/`) aggregated by `ui/tiers/` and served by `run_ui.py`.

---

## 📝 Session Log

| Date | Version | Changes |
|------|---------|---------|
| 2026-07-01 | 0.1.0 | Initial project — standard notebook + PS1 scripts |
| 2026-07-27 | 0.1.1 | Agentic 7-layer audit + baseline analysis |
| 2026-07-28 | 0.1.2 | Advanced tier with 8 forensic modules |
| 2026-07-28 | 0.1.3 | Three-fold restructuring; agentic as orchestrator |
| 2026-07-28 | 0.1.4 | tiers/ module; dual-mode (once + continuous) |
| 2026-07-28 | 0.1.5 | Live web UI with SPA dashboard |
| 2026-07-29 | 0.1.6 | Shared cross-tier database with flag levels |
| 2026-07-29 | 0.1.7 | LLM-powered review via DeepSeek V4 |
| 2026-07-29 | 0.1.8 | .env moved to agentic_check/LLMs/; codex_agent integrated |
| 2026-07-29 | 0.1.9 | 6-row layout + agentic chat + unified findings table |
| 2026-07-29 | 0.1.10 | All notebooks converted to pure documentation |
| 2026-07-29 | 0.1.11 | Dashboard notebook enriched with Mermaid diagrams |
| 2026-07-29 | 0.1.12 | assets/ folder + screenshot + comprehensive GitHub-style README |
| 2026-08-02 | 0.2.0 | **Decentralized database** — SQLite own process (WAL, concurrent R/W, auto-spawn) |
| 2026-08-02 | 0.2.1 | **Decentralized tiers** — standard/advanced run_once+monitor as own processes; UI tiers aggregation |
| 2026-08-02 | 0.2.2 | **Offense wing** — cyberoffensetools portal (127.0.0.2:8766) + full_strike playbook |
| 2026-08-02 | 0.2.3 | **Agentic offense** — Strike agent (DeepSeek Flash, PowerShell weapon, legal-boundary hook) |
| 2026-08-02 | 0.2.4 | **IPP framework** — protocol/registries/pipeline/hooks/context/KGP/ACP/RP/composition/api |
| 2026-08-02 | 0.2.5 | **Streaming agent chat** — live foldable process (thinking · tools · final markdown answer) |
| 2026-08-02 | 0.2.6 | **Agent enhancements** — Aegis defense prompt, ps_recon/ps_history tools, read-only guard, markdown rendering |
