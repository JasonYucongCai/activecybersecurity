# 🛡️ Standard Cybersecurity Check & Defense

**Tier 1 — Quick Hygiene Tool**

This folder is a **tool** invoked by the Agentic Check orchestrator. 5-layer hygiene scan (~2 min). Writes findings at flag_level=1 to shared DB.

## Contents

| File | Purpose |
|------|---------|
| `ActiveCybersecurity_Defense_Check.ipynb` | **Documentation notebook** |
| `scan_installed.ps1` | Registry program enumeration |
| `scan_firewall.ps1` | Non-Microsoft firewall rule audit |
| `scan_logs.ps1` | Windows Event Logs |
| `scan_tasks.ps1` | Scheduled task anomaly detection |
| `cyber_defense_outputs/` | CSV/HTML outputs |

## 5 Layers

| # | Layer | Tools |
|---|-------|-------|
| 1 | System Baseline | psutil — CPU, RAM, disk, boot |
| 2 | Process Review | Flag: temp paths, suspicious names, cmdline keywords |
| 3 | Network Review | Flag: sensitive ports, public endpoints |
| 4 | Security Posture | PowerShell Get-MpComputerStatus, Get-NetFirewallProfile |
| 5 | Persistence | Registry Run keys, Event IDs 4624/4625 |

## Cross-Tier

```python
from tiers.standard_check import run_once
results = run_once()  # 5 layers, writes to shared database at flag_level=1
```

## Session Log

| Date | Version | Changes |
|------|---------|---------|
| 2026-07-01 | 1.0.0 | Initial release — 5-layer hygiene |
| 2026-07-28 | 1.1.0 | Restructured as tool tier; cross-tier integration |
| 2026-07-29 | 2.0.0 | Extracted to tiers/standard_check.py |
| 2026-07-29 | 2.1.0 | Notebook converted to pure documentation |
