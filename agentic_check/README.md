# 🤖 Agentic Cybersecurity Check

**Predominant Architecture — Central Orchestrator & Layer Audit with LLM Review + PowerShell**

## Overview

This folder is the central nervous system of ActiveCyberDefense:

1. **Layer deep-dive audit** (9 layers) with PowerShell deep recon & anomaly detection
2. **LLM-powered review** via DeepSeek V4 — not hardcoded patterns
3. **PowerShell capability** — `powershell.py` gives the tier + defense agent full
   local PowerShell execution (15 defense recon snippets, guardrailed, audit-logged)
4. **Cross-tier orchestration** — invokes Standard and Advanced tiers
5. **Houses canonical .env** in `LLMs/.env`
6. **Contains codex agent + tools** for autonomous threat investigation

## Contents

| Path | Purpose |
|------|---------|
| `DeepSecurity_Baseline_Analysis.ipynb` | **Documentation notebook** |
| `LLMs/` | LLM providers (DeepSeek V4, Grok) + `.env` |
| `codex_agent/` | Codex engine — 19-tool autonomous agent |
| `codex_tool/` | Tool implementations |
| `powershell.py` | ⚡ **PowerShell capability** — executor + 15 defense recon snippets + guardrails + audit log |
| `runner.py` | Tier-2 runner — the 9-layer audit + LLM review (PowerShell-powered) |
| `tier_tools.py` | IPP tier ops + `db_query` dataset tool + **`ps_execute` / `ps_recon` / `ps_history`** |
| `config.py` | Bridge — loads LLMs/.env for all modules |
| `scan_deep_*.ps1` | PowerShell deep scan scripts |
| `cyber_defense_outputs/` | CSV outputs |
| `security_baselines/` | JSON baselines |

## PowerShell Capability (`powershell.py`)

The agentic check now has first-class PowerShell:

- **`run_powershell(script, timeout)`** — executes any PS script on this host
  (UTF-8/GBK-safe, timeout, truncation, audit-logged to `logs/powershell_history.log`)
- **Guardrails** — blocks commands that would destroy the host or disable its
  own defenses (`Set-NetFirewallProfile -Enabled $false`, `Stop-Service WinDefend`,
  drive wipes, shutdown, etc.)
- **15 defense recon snippets** (`run_recon(kind)`):
  `processes, network, listeners, firewall, services, dns_cache, hosts,
  suspicious_ps, defender, failed_logins, new_users, installed_programs,
  persistence, critical_dlls, scheduled_tasks`
- Exposed to agents as IPP tools: **`ps_execute`** (approved), **`ps_recon`**,
  **`ps_history`** — registered in the shared `ipp` ToolRegistry

## LLM-Powered Review Flow

```
Standard Check → flags L1 findings
        ↓
Agentic Check → batches findings, sends to DeepSeek V4
        ↓
LLM returns: false_positive or confirmed with reasons
        ↓
Database updated at flag_level=2
        ↓
Advanced Check → deep-analyzes confirmed (PE, threat intel)
```

## Session Log

| Date | Version | Changes |
|------|---------|---------|
| 2026-07-27 | 0.1.0 | Initial 7-layer audit |
| 2026-07-28 | 0.1.1 | Orchestrator architecture |
| 2026-07-29 | 0.1.2 | LLM-powered review (DeepSeek V4) |
| 2026-07-29 | 0.1.3 | Codex agent + codex tools integrated |
| 2026-07-29 | 0.1.4 | .env moved to LLMs/ |
| 2026-07-29 | 0.1.5 | Notebook converted to pure documentation |
| 2026-08-02 | 0.2.0 | PowerShell capability (ps_recon), Aegis agent, read-only guard, streaming |
