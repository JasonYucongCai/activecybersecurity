# 🤖 Agentic Cybersecurity Check

**Predominant Architecture — Central Orchestrator & 7-Layer Audit with LLM Review**

## Overview

This folder is the central nervous system of ActiveCyberDefense:

1. **7-layer deep-dive audit** with baseline diffing & anomaly detection
2. **LLM-powered review** via DeepSeek V4 — not hardcoded patterns
3. **Cross-tier orchestration** — invokes Standard and Advanced tiers
4. **Houses canonical .env** in `LLMs/.env`
5. **Contains codex agent + tools** for autonomous threat investigation

## Contents

| Path | Purpose |
|------|---------|
| `DeepSecurity_Baseline_Analysis.ipynb` | **Documentation notebook** |
| `LLMs/` | LLM providers (DeepSeek V4, Grok) + `.env` |
| `codex_agent/` | Codex engine — 19-tool autonomous agent |
| `codex_tool/` | Tool implementations |
| `config.py` | Bridge — loads LLMs/.env for all modules |
| `scan_deep_*.ps1` | PowerShell deep scan scripts |
| `cyber_defense_outputs/` | CSV outputs |
| `security_baselines/` | JSON baselines |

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
| 2026-07-27 | 1.0.0 | Initial 7-layer audit |
| 2026-07-28 | 2.0.0 | Orchestrator architecture |
| 2026-07-29 | 3.0.0 | LLM-powered review (DeepSeek V4) |
| 2026-07-29 | 3.1.0 | Codex agent + codex tools integrated |
| 2026-07-29 | 3.2.0 | .env moved to LLMs/ |
| 2026-07-29 | 4.0.0 | Notebook converted to pure documentation |
