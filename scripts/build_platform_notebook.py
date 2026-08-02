#!/usr/bin/env python3
"""
Build ActiveCybersecurityPlatform.ipynb — comprehensive documentation
notebook with Mermaid graphs showing how the decentralized platform works.

Run:  python scripts/build_platform_notebook.py
Output: assets/ActiveCybersecurityPlatform.ipynb
"""

from __future__ import annotations

import json
from pathlib import Path

ASSETS = Path(__file__).resolve().parent.parent / "assets"
OUT = ASSETS / "ActiveCybersecurityPlatform.ipynb"


def md(text: str) -> dict:
    return {
        "cell_type": "markdown",
        "metadata": {},
        "source": [line + "\n" for line in text.splitlines()],
    }


CELLS = []

# ════════════════════════════════════════════════════════════════
# 1. Title + Platform Overview
# ════════════════════════════════════════════════════════════════
CELLS.append(md(f"""# 🛡️⚔️ Active Cybersecurity Platform

**Decentralized AI-Driven Endpoint Defense & Counter-Strike — v0.2**

A three-tier Windows EDR (Standard / Agentic / Advanced) plus a legal
counter-strike wing (ActiveCyberOffense), unified by an **IPP
(Information Processing Protocol)** framework and a **decentralized
SQLite database** that runs as its own process.

| Wing | Packages | Role |
|------|----------|------|
| 🛡️ **Defense** | `standard_check/` · `agentic_check/` · `advanced_check/` | Detect, review, escalate |
| ⚔️ **Offense** | `cyberoffensetools/` · `agentic_offense/` | Legal counter-measures |
| 🧬 **Framework** | `ipp/` | IPP abstraction: MCP/ACP/KGP/RP |
| 🗄️ **Data** | `database/` | SQLite server (own process, WAL concurrent) |
| 🖥️ **UI** | `ui/` (incl. `ui/tiers/`) · `run_ui.py` | Dashboards + portals |

```mermaid
graph TB
    subgraph UI["🖥️ UI Layer"]
        UI_DEF["run_ui.py — Defense Dashboard<br/>127.0.0.1:8765"]
        UI_OFF["Offense Portal (iframe tab)<br/>127.0.0.2:8766"]
        UI_T["ui/tiers/ — aggregation"]
    end

    subgraph DEFENSE["🛡️ Defense Checks (each in its OWN process)"]
        T1["standard_check/<br/>5 tools + run_once + monitor"]
        T2["agentic_check/<br/>runner.py + PowerShell + LLM review"]
        T3["advanced_check/<br/>8 modules + tools + deep_analyze"]
    end

    subgraph OFFENSE["⚔️ Offense (legal counter-strike)"]
        O1["cyberoffensetools/<br/>11 strike tools"]
        O2["agentic_offense/<br/>DeepSeek-Flash agent"]
    end

    subgraph IPP["🧬 ipp/ Framework"]
        IPP1["ToolRegistry (MCP)"]
        IPP2["AgentRegistry (ACP)"]
        IPP3["KnowledgeGraph (KGP)"]
        IPP4["Reference (RP)"]
    end

    DB[("🗄️ database/ SQLite server<br/>127.0.0.1:8767 — WAL concurrent")]

    UI_T --> T1 & T2 & T3
    UI_DEF --> UI_T
    UI_DEF --> UI_OFF
    T1 --> DB
    T2 --> DB
    T3 --> DB
    DB --> O1
    O1 --> O2
    O2 --> IPP1
    T2 --> IPP1
    O2 --> IPP2
    DB --> IPP3
    IPP3 --> IPP4
"""))

# ════════════════════════════════════════════════════════════════
# 2. Decentralized Process / Thread Topology
# ════════════════════════════════════════════════════════════════
CELLS.append(md("""## 🖥️ Multiprocess & Multithread Topology

The platform is genuinely **decentralized**: every check and the database
run in their **own processes**, and the DB server serves **concurrent
reads** across threads.

```mermaid
graph TD
    subgraph P1["PROCESS 1 — python run_ui.py"]
        M1["Main: HTTPServer :8765 (defense SPA)"]
        M2["Thread: offense portal :8766"]
        M3["Thread: auto-open browser"]
    end

    subgraph P2["PROCESS 2 — python -m database.server"]
        DB1["Main: HTTPServer :8767 (RPC)"]
        DB2["Handler thread A → read conn A (WAL)"]
        DB3["Handler thread B → read conn B (WAL)"]
        DB4["Handler thread C → write_lock → write conn"]
    end

    subgraph P3["PROCESS 3+ — one-time checks (on demand)"]
        S1["standard_check/run_once.py"]
        S2["→ tool 1 system_baseline.py (subprocess)"]
        S3["→ tool 2 process_review.py (subprocess)"]
        S4["→ … tool 5 (subprocess)"]
    end

    M1 -->|/api/run?tier=standard| S1
    S2 -->|RPC upsert_finding| DB2
    S3 -->|RPC upsert_finding| DB2
    M1 -->|/api/db reads| DB2
    DB4 --> SQL[("database/findings.db")]
"""))

# ════════════════════════════════════════════════════════════════
# 3. Database Concurrency
# ════════════════════════════════════════════════════════════════
CELLS.append(md("""## 🗄️ The Database — concurrent SQL in its own process

`database/server.py` runs SQLite in **WAL** mode with thread-local read
connections — so **N readers run concurrently** while writes are
serialized (and readers keep working during a write).

```mermaid
sequenceDiagram
    participant C1 as Client 1 (read)
    participant C2 as Client 2 (read)
    participant C3 as Client 3 (write)
    participant S as database/server.py
    participant W as WAL Journal

    C1->>S: get_findings(...)
    C2->>S: get_stats(...)
    S->>W: read (no lock — concurrent)
    C3->>S: upsert_finding(...)
    S->>S: acquire _write_lock (single writer)
    S->>W: write (readers continue via WAL)
    C1-->>S: results
    C2-->>S: results
    C3-->>S: ok
    Note over S,W: Stress-verified: 8 readers + 4 writers, 2.5s, 0 errors
```
"""))

# ════════════════════════════════════════════════════════════════
# 4. Three-Tier Defense + Flag Levels
# ════════════════════════════════════════════════════════════════
CELLS.append(md("""## 🛡️ Three-Tier Defense & Flag Progression

| Tier | Package | Runs in | Writes |
|------|---------|---------|--------|
| **T1 Standard** | `standard_check/` | own process (`run_once.py` → 5 tool subprocesses) | `flag_level=1` |
| **T2 Agentic** | `agentic_check/runner.py` | in-process runner + **PowerShell deep recon** + DeepSeek review | `flag_level=2` |
| **T3 Advanced** | `advanced_check/` | own process (`run_once.py` → 9 tool subprocesses) | `flag_level=3` |

```mermaid
sequenceDiagram
    participant S as Standard Check (L1)
    participant A as Agentic Check (L2)
    participant X as Advanced Check (L3)
    participant DB as database/ (SQLite)
    participant LLM as DeepSeek

    S->>DB: write findings flag_level=1 (unreviewed)
    A->>DB: read unreviewed L1
    A->>LLM: batch review (5 per call)
    LLM-->>A: false_positive | confirmed
    A->>DB: upgrade to flag_level=2
    X->>DB: read L2 confirmed
    X->>X: PE analysis / threat intel / MITRE
    X->>DB: upgrade to flag_level=3 (escalated/analyzed)
```
"""))

# ════════════════════════════════════════════════════════════════
# 5. IPP Framework
# ════════════════════════════════════════════════════════════════
CELLS.append(md("""## 🧬 IPP — Information Processing Protocol

Every component is an IPP: `IPP = (Input, Compute, Output)`. Composition
is closed (`B∘A` is an IPP), so agents → tools → knowledge-graph →
references compose at arbitrary depth.

```mermaid
graph LR
    subgraph P["Peer protocols (independent, equal IPPs)"]
        MCP["MCP — ToolRegistry<br/>4-stage pipeline<br/>resolve→validate→prepare→invoke"]
        ACP["ACP — AgentRegistry<br/>multi-agent, opaque cards"]
        KGP["KGP — KnowledgeGraph<br/>BFS + JSON persistence"]
        RP["RP — References<br/>threat-intel store"]
        LLM["LLM — DeepSeek<br/>defense pro / offense flash"]
    end

    subgraph API["Unified Decentralized API layer"]
        API1["ipp/api.py"]
    end

    MCP --- API1
    ACP --- API1
    KGP --- API1
    RP --- API1
    LLM --- API1
"""))

# ════════════════════════════════════════════════════════════════
# 6. Agents
# ════════════════════════════════════════════════════════════════
CELLS.append(md("""## 🤖 The Two Agents

| Agent | Engine | Model | Can operate |
|-------|--------|-------|-------------|
| Defense agent | `agentic_check/` (CodexEngine) | DeepSeek **v4-pro** | 9-layer audit + **PowerShell** + LLM review, tier tools |
| Offense agent | `agentic_offense/` (OffenseEngine) | DeepSeek **v4-flash** | block / sinkhole / report / enrich / tarpit / PowerShell |

Both are registered in the ACP AgentRegistry and share the IPP
ToolRegistry — including the **tier operation tools** and the
**`db_query` dataset sub-tool**:

```mermaid
graph LR
    AG["🤖 Agent (defense or offense)"]
    subgraph TOOLS["Shared ipp ToolRegistry"]
        TR1["tier_run_once"]
        TR2["tier_monitor"]
        TR3["standard_tool / advanced_tool"]
        TR4["db_query (dataset sub-tool)"]
        TR5["ps_execute / ps_recon (defense PowerShell)"]
        TR6["offense weapons (block, sinkhole, ...)"]
    end
    DB[("🗄️ database/")]
    AG --> TR1 & TR2 & TR3 & TR4 & TR5 & TR6
    TR1 --> DB
    TR4 --> DB
    TR6 --> DB
```

### ⚡ Defense PowerShell capability

`agentic_check/powershell.py` gives the defense tier + agent full local
PowerShell:

- **Executor** — `run_powershell(script, timeout)` (UTF-8/GBK-safe,
  audit-logged to `agentic_check/logs/powershell_history.log`)
- **Guardrails** — blocks commands that destroy the host or disable its
  own defenses (firewall off, Defender stop, drive wipe, shutdown…)
- **15 read-only recon snippets** — `processes, network, listeners,
  firewall, services, dns_cache, hosts, suspicious_ps, defender,
  failed_logins, new_users, installed_programs, persistence,
  critical_dlls, scheduled_tasks`
- Exposed as IPP tools: **`ps_execute`** (approval-gated), **`ps_recon`**,
  **`ps_history`** — used by the 9-layer runner (L7 security events, L8
  installed programs, L9 PowerShell deep recon)
"""))

# ════════════════════════════════════════════════════════════════
# 7. Offense Toolkit
# ════════════════════════════════════════════════════════════════
CELLS.append(md("""## ⚔️ ActiveCyberOffense — legal counter-strike

The offense wing turns **confirmed** attacker targets (from the DB) into
one-click counter-measures. **Legal active-defense only** — acts on this
host (firewall, hosts file, local listeners) and public passive APIs.

```mermaid
graph TD
    DB[("🗄️ database/ confirmed targets")]
    BR["cyberoffensetools/tools/db_bridge.py"]
    PORT["Offense portal 127.0.0.2:8766"]
    ENG["StrikeEngine"]
    AG["agentic_offense agent (flash)"]

    subgraph WEAPONS["Legal weapons"]
        W1["block — firewall IP block (netsh)"]
        W2["sinkhole — hosts file 0.0.0.0"]
        W3["report — ISP/CERT abuse report"]
        W4["enrich — RDAP / whois / Shodan"]
        W5["tarpit — deception listener"]
        W6["powershell — local recon/neutralize"]
    end

    DB --> BR --> PORT --> ENG --> WEAPONS
    AG --> WEAPONS
    ENG -->|audit + KGP| KG[("database/knowledge_graph.json")]
"""))

# ════════════════════════════════════════════════════════════════
# 8. UI Layout
# ════════════════════════════════════════════════════════════════
CELLS.append(md("""## 🖥️ Dashboard — Defense ↔ Offense mode tabs + 6 rows

`run_ui.py` serves a single-page dashboard at `http://127.0.0.1:8765`
with two top-level mode tabs; the offense tab embeds the portal.

```mermaid
block-beta
    columns 1
    block:TAB["Mode tabs"]
        T1["🛡️ activecyberdefense"] T2["⚔️ activecyberoffense (iframe)"]
    end
    block:R1["Row 1 — System header"]
        H["hostname | CPU | RAM | disks | boot"]
    end
    block:R2["Row 2 — Risk + DB bar"]
        B["HIGH/MED/LOW | L1 L2 L3 counts | ✅ cleared | 🗑 Clear"]
    end
    block:R3["Row 3 — Action cards"]
        C1["🛡️ Standard — [One-Time] [Monitor]"]
        C2["🤖 Agentic — [One-Time] [Monitor]"]
        C3["🚀 Advanced — [One-Time] [Monitor]"]
    end
    block:R4["Row 4 — Agentic chat (review findings)"]
        CH["prompt → DeepSeek review → verdicts in DB"]
    end
    block:R5["Row 5 — Unified cross-tier findings table"]
        TB["Category | Detail | S | A | X | Notes"]
    end
    block:R6["Row 6 — Tabbed detail panels"]
        TP["Standard | Agentic | Advanced"]
    end
```
"""))

# ════════════════════════════════════════════════════════════════
# 9. Data Flow
# ════════════════════════════════════════════════════════════════
CELLS.append(md("""## 🔄 End-to-End Data Flow

```mermaid
flowchart TD
    A["🔬 One-Time button"] --> B["ui/tiers/standard_once()"]
    B --> C["subprocess: standard_check/run_once.py"]
    C --> D["subprocess: process_review.py"]
    D -->|"RPC upsert_finding"| E[("database/ server 8767")]
    E --> F["database/findings.json export (legacy)"]
    F --> G["cyberoffensetools db_bridge"]
    G --> H["Offense portal target list"]
    H --> I["⚔️ STRIKE → StrikeEngine"]
    I --> J["firewall block + abuse report + KGP"]
    E --> K["Agentic LLM review upgrades L2"]
    K --> E
```
"""))

# ════════════════════════════════════════════════════════════════
# 10. Project Filesystem (current)
# ════════════════════════════════════════════════════════════════
CELLS.append(md("""## 📁 Project Filesystem (v0.2)

```
activecybersecurity/
├── run_ui.py                     ← Main entry: web server + SPA dashboard
├── requirements.txt              ← Dependencies (permissive licenses)
├── ui/                           ← Dashboard layer
│   ├── tiers/                    ← three-tier aggregation + docs
│   │   ├── __init__.py           ← standard/agentic/advanced once+monitor
│   │   └── README.md             ← tier architecture docs
│   ├── components/               ← StatusPanel, TierLauncher, ... (lazy)
│   └── __init__.py               ← lazy loader
│
├── database/                     ← DECENTRALIZED DB (code + data)
│   ├── server.py                 ← SQLite server (own process, WAL, :8767)
│   ├── client.py                 ← auto-spawn client (RPC)
│   ├── patterns.py               ← shared heuristics
│   ├── schema.py                 ← SQL schema
│   ├── findings.db               ← the SQLite store
│   └── findings.json             ← legacy export
│
├── standard_check/               ← Tier 1 package
│   ├── tools/                    ← 5 standalone tool scripts
│   ├── run_once.py               ← One-Time button script (own process)
│   └── monitor.py                ← Monitor button script
│
├── agentic_check/                ← Tier 2 package
│   ├── runner.py                 ← 9-layer + PowerShell + LLM review
│   ├── powershell.py             ← ⚡ executor + 15 defense recon snippets
│   ├── tier_tools.py             ← IPP tier ops + ps_execute/ps_recon + db_query
│   ├── LLMs/                     ← DeepSeek/Grok providers + .env
│   └── codex_agent/ codex_tool/  ← agent engine + tools
│
├── advanced_check/               ← Tier 3 package
│   ├── modules/                  ← 8 forensic modules
│   ├── tools/                    ← 9 standalone tool scripts
│   ├── run_once.py / monitor.py
│   └── config/ scripts/          ← YARA rules, PowerShell
│
├── ipp/                          ← IPP framework
│   ├── protocol.py registries.py pipeline.py hooks.py
│   ├── knowledge.py agent.py reference.py composition.py api.py
│   └── README.md
│
├── cyberoffensetools/            ← counter-strike toolkit
│   ├── server.py                 ← offense portal :8766
│   ├── engine.py                 ← StrikeEngine
│   └── tools/                    ← blocklist, sinkhole, osint, ...
│
├── agentic_offense/              ← offense agent (DeepSeek flash)
│   ├── agent/engine.py           ← OffenseEngine + legal-boundary hooks
│   ├── weapons/                  ← 15 BaseWeapons + PowerShell
│   └── LLMs/                     ← flash provider
│
└── assets/                       ← screenshots, docs, platform notebook
    └── ActiveCybersecurityPlatform.ipynb ← this notebook
```
"""))

# ════════════════════════════════════════════════════════════════
# 11. Tier Comparison
# ════════════════════════════════════════════════════════════════
CELLS.append(md("""## 📊 Tier Capability Comparison

| Feature | Standard (T1) | Agentic (T2) | Advanced (T3) |
|---------|:---:|:---:|:---:|
| Run mode | own process | runner | own process |
| System baseline | ✅ | ✅ | ✅ + statistical |
| Process analysis | ✅ psutil | ✅ + DLL integrity | ✅ + PE entropy + MITRE |
| Network analysis | ✅ | ✅ + deep | ✅ + threat intel |
| Persistence | ✅ Run keys | ✅ + deep | ✅ + YARA |
| Security events | — | ✅ (4625/4624/4720) | — |
| Memory forensics | — | — | ✅ |
| ETW / Sysmon | — | — | ✅ |
| Sigma / SIEM | — | — | ✅ |
| LLM review | — | ✅ DeepSeek | ✅ triage |
| Flag level | 1 | 2 | 3 |
"""))

# ════════════════════════════════════════════════════════════════
# 12. Quick Start
# ════════════════════════════════════════════════════════════════
CELLS.append(md("""## 🚀 Quick Start

```powershell
pip install -r requirements.txt
python run_ui.py
```

- Defense dashboard: `http://127.0.0.1:8765` (mode tabs: defense / offense)
- Offense portal: `http://127.0.0.2:8766` (embedded iframe tab)
- Database server: `127.0.0.1:8767` (auto-spawned by the client)

### Programmatic use

```python
from ui.tiers import standard_once, agentic_once, advanced_once
from database import upsert_finding, get_findings, get_stats

results = standard_once()   # spawns own process, writes L1
stats = get_stats()         # {total: ..., by_level: {...}}

# agents can operate tiers + dataset
import sys; sys.path.insert(0, "agentic_check")
import tier_tools   # registers tier_run_once, db_query, ...
```

### Offense

```python
import cyberoffensetools as aco
aco.run_action("full_strike", target="1.2.3.4")   # enrich→block→report

from agentic_offense import OffenseAgent
reply = OffenseAgent().chat("enrich 1.2.3.4 then block it")
```
"""))

# ════════════════════════════════════════════════════════════════
# 13. Session Log
# ════════════════════════════════════════════════════════════════
CELLS.append(md("""## 📝 Session Log

| Date | Version | Changes |
|------|---------|---------|
| 2026-07-28 | 1.0.0 | Initial dashboard + UI components |
| 2026-07-29 | 7.0.0 | 6-row layout + agentic chat + unified findings table |
| 2026-08-01 | 7.1.0 | ⚔️ ActiveCyberOffense tab + cyberoffensetools + agentic_offense |
| 2026-08-01 | 7.2.0 | 🧬 IPP framework — protocol/registries/pipeline/hooks/KGP |
| 2026-08-02 | 7.3.0 | Decentralized: DB in own process (WAL), tier checks in own processes |
| 2026-08-02 | 7.3.x | Fully flattened: tiers/ docs → ui/tiers/, code in top-level packages |
"""))


def main():
    nb = {
        "cells": CELLS,
        "metadata": {
            "kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
            "language_info": {"name": "python", "version": "3.11"},
        },
        "nbformat": 4,
        "nbformat_minor": 5,
    }
    ASSETS.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(nb, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"Wrote {OUT} with {len(CELLS)} markdown cells")


if __name__ == "__main__":
    main()
