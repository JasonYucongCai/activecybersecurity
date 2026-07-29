# 🛡️ Active Cybersecurity Defense System

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![Windows](https://img.shields.io/badge/platform-Windows-0078D6.svg)](https://www.microsoft.com/windows)
[![DeepSeek V4](https://img.shields.io/badge/LLM-DeepSeek_V4-6C47FF.svg)](https://platform.deepseek.com)

**Three-Tier Windows Endpoint Detection & Response Framework with Live Web UI**

A modular cybersecurity assessment platform that scales from a quick 2-minute daily hygiene check to a full AI-powered, multi-module defense analysis with cross-tier shared database and LLM-powered threat review.

---

![Dashboard Screenshot](assets/dashboard_v7_screenshot.png)

*ActiveCyberDefense Live Dashboard v7.0 — 6-row layout: System Header, Risk Bar, Action Cards, Agentic Chat, Unified Findings Table, Tabbed Detail Panels*

---

## 📋 Table of Contents

- [🚀 Quick Start](#-quick-start)
- [🏗️ Architecture](#%EF%B8%8F-architecture)
- [🔬 How It Works](#-how-it-works)
- [📁 Project Structure](#-project-structure)
- [📊 Tier Comparison](#-tier-comparison)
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

Opens browser at `http://127.0.0.1:8765` with a live 6-row SPA dashboard.

### Dashboard Layout

| Row | Content |
|-----|---------|
| 1 | System header — hostname, CPU cores, RAM, disk usage, boot time |
| 2 | Risk bar — HIGH/MEDIUM/LOW badge, flag count, DB stats, Clear button |
| 3 | Action cards — 3 tier cards with One-Time Check + Continuous Monitor |
| 4 | Agentic Chat — type "review all findings" for LLM-powered DeepSeek V4 review |
| 5 | Unified Findings Table — 3-column cross-tier flag progression |
| 6 | Tabbed Detail Panels — tier-specific deep-dive results |

---

## 🏗️ Architecture

```
┌──────────────────────────────────────────────────────────────┐
│  🤖 agentic_check/  ← PREDOMINANT ARCHITECTURE               │
│  Central orchestrator + 7-layer audit + LLM-powered review   │
│  Houses canonical LLMs/.env + codex agent + codex tools      │
│  Coordinates the two tool tiers below on demand.             │
├───────────────────────────┬──────────────────────────────────┤
│  🛡️ standard_check/       │  🚀 advanced_check/               │
│  TOOL: Quick 5-layer scan │  TOOL: 8 forensic/AI modules    │
│  ~2 min, flag_level=1     │  ~5-10 min, flag_level=3         │
└───────────────────────────┴──────────────────────────────────┘
```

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
| Codex Agent Engine | `agentic_check/codex_agent/engine.py` | 19-tool autonomous agent loop |
| Codex Tools | `agentic_check/codex_tool/tools.py` | Shell, file, search, web, notification tools |
| Grok Provider | `agentic_check/LLMs/grok/provider.py` | xAI API fallback (disabled by default) |
| Config Bridge | `agentic_check/config.py` | Centralized .env loader for all LLM modules |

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

7-layer deep-dive extending Standard layers. Uses **LLM-powered review** instead of hardcoded rules.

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
├── .gitignore
├── assets/                           ← Screenshots and static assets
│   └── dashboard_v7_screenshot.png
│
├── tiers/                            ← CORE ENGINE
│   ├── __init__.py                   ← Package init, exports all tiers
│   ├── database.py                   ← Shared patterns, .env loader, monitor status, findings CRUD
│   ├── standard_check.py             ← Tier 1: run_once() + start_monitoring()
│   ├── agentic_check.py              ← Tier 2: 7-layer + LLM-powered review
│   ├── advanced_check.py             ← Tier 3: 8 forensic modules + deep analysis
│   └── README.md
│
├── standard_check_and_defense/       ← TOOL: Quick 5-layer hygiene
│   ├── ActiveCybersecurity_Defense_Check.ipynb
│   ├── scan_*.ps1                    ← PowerShell scan scripts
│   └── README.md
│
├── agentic_check/                    ← PREDOMINANT ORCHESTRATOR
│   ├── DeepSecurity_Baseline_Analysis.ipynb
│   ├── LLMs/                         ← LLM providers + canonical .env
│   │   ├── .env                      ← ALL API KEYS live here
│   │   ├── deepseek/provider.py      ← DeepSeek V4 (1M context, thinking mode)
│   │   └── grok/provider.py          ← Grok/xAI (optional fallback)
│   ├── codex_agent/engine.py         ← 19-tool autonomous agent engine
│   ├── codex_tool/tools.py           ← Tool implementations + dispatch
│   ├── config.py                     ← Bridge: loads LLMs/.env for all modules
│   ├── scan_deep_*.ps1               ← PowerShell deep scan scripts
│   └── README.md
│
├── advanced_check/                   ← TOOLSET: 8 forensic modules
│   ├── Advanced_ActiveCyber_Defense.ipynb
│   ├── modules/                      ← 8 Python forensic modules
│   │   ├── deepseek_agent.py         ← LLM triage, batch review, correlation
│   │   ├── statistical_anomaly.py    ← Z-score, percentile rank
│   │   ├── mitre_mapper.py           ← 100+ ATT&CK patterns
│   │   ├── threat_intel.py           ← VT + AbuseIPDB + OTX
│   │   ├── etw_consumer.py           ← ETW + Sysmon
│   │   ├── memory_forensics.py       ← Injection / hollowing / hidden
│   │   ├── pe_analyzer.py            ← PE entropy + imports
│   │   └── sigma_engine.py           ← Sigma rules + SIEM export
│   ├── config/yara_rules/            ← 15+ production YARA rules
│   └── README.md
│
├── ui/                               ← PLUGGABLE DASHBOARD COMPONENTS
│   ├── components/
│   │   ├── status_panel.py           ← System health + API status
│   │   ├── tier_launcher.py          ← One-click tier launch cards
│   │   ├── config_editor.py          ← .env viewer & validator
│   │   └── report_viewer.py          ← Past run report browser
│   └── README.md
│
└── database/                         ← RUNTIME ARTIFACTS (auto-created, gitignored)
    ├── findings.json                 ← Cross-tier findings store
    └── history/                      ← Timestamped snapshots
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
from tiers import standard_once, agentic_once, advanced_once

# One-time intensive checks
results = standard_once()   # 5 layers, ~8s, writes L1
results = agentic_once()    # 7 layers + LLM review, ~12s, writes L2
results = advanced_once()   # 7 modules, ~3s, writes L3

# Continuous monitoring
from tiers import standard_monitor
thread = standard_monitor(interval_seconds=60)

# Database queries
from tiers.database import get_findings, get_stats
stats = get_stats()  # {total: 86, by_level: {1: 0, 2: 86, 3: 0}, ...}
```

---

## 📓 Notebooks

All 4 Jupyter notebooks are **pure documentation** (0 code cells) with Mermaid diagrams.

All code lives in `tiers/` and `run_ui.py`.

---

## 📝 Session Log

| Date | Version | Changes |
|------|---------|---------|
| 2026-07-01 | 1.0.0 | Initial project — standard notebook + PS1 scripts |
| 2026-07-27 | 2.0.0 | Agentic 7-layer audit + baseline analysis |
| 2026-07-28 | 3.0.0 | Advanced tier with 8 forensic modules |
| 2026-07-28 | 4.0.0 | Three-fold restructuring; agentic as orchestrator |
| 2026-07-28 | 5.0.0 | tiers/ module; dual-mode (once + continuous) |
| 2026-07-28 | 6.0.0 | Live web UI with SPA dashboard |
| 2026-07-29 | 7.0.0 | Shared cross-tier database with flag levels |
| 2026-07-29 | 8.0.0 | LLM-powered review via DeepSeek V4 |
| 2026-07-29 | 9.0.0 | .env moved to agentic_check/LLMs/; codex_agent integrated |
| 2026-07-29 | 10.0.0 | 6-row layout + agentic chat + unified findings table |
| 2026-07-29 | 11.0.0 | All notebooks converted to pure documentation |
| 2026-07-29 | 12.0.0 | Dashboard notebook enriched with Mermaid diagrams |
| 2026-07-29 | 13.0.0 | assets/ folder + screenshot + comprehensive GitHub-style README |
