# 🚀 Advanced Active Cybersecurity Defense

**Tier 3 — Cutting-Edge Forensics & AI Toolset**

This is a TOOLSET invoked by the Agentic Check orchestrator. 8 on-demand forensic & AI modules.

## Contents

| Path | Purpose |
|------|---------|
| `Advanced_ActiveCyber_Defense.ipynb` | **Documentation notebook** |
| `modules/deepseek_agent.py` | DeepSeek V4 LLM triage |
| `modules/statistical_anomaly.py` | Z-score, Mahalanobis anomaly scoring |
| `modules/mitre_mapper.py` | 100+ MITRE ATT&CK patterns |
| `modules/threat_intel.py` | VT + AbuseIPDB + OTX enrichment |
| `modules/etw_consumer.py` | ETW kernel tracing + Sysmon |
| `modules/memory_forensics.py` | Injection, hollowing, hidden processes |
| `modules/pe_analyzer.py` | PE section entropy, imports |
| `modules/sigma_engine.py` | Sigma rules + SIEM export |
| `config/yara_rules/` | 15+ production YARA rules |
| `scripts/` | PowerShell: ETW tracing, memory scan, Sigma export |

## Cross-Tier

```python
from tiers.advanced_check import run_once
results = run_once()  # 7 modules + deep analysis of confirmed findings
```

## Session Log

| Date | Version | Changes |
|------|---------|---------|
| 2026-07-28 | 0.1.0 | Initial 8-module framework |
| 2026-07-29 | 0.1.1 | Deep-analyzes confirmed findings (PE + threat intel) |
| 2026-07-29 | 0.1.2 | Extracted to tiers/advanced_check.py |
| 2026-07-29 | 0.1.3 | Notebook converted to pure documentation |
| 2026-08-02 | 0.2.0 | Decentralized: tools/ + run_once.py + monitor.py as own processes |
