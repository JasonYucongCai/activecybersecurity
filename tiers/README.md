# 📦 Tiers — Core Analysis Engine

Three-tier cybersecurity analysis engine with shared database.

## Files

| File | Role |
|------|------|
| `database.py` | Shared patterns, .env loader, monitor status, findings DB |
| `standard_check.py` | Tier 1: 5-layer hygiene — writes findings at flag_level=1 |
| `agentic_check.py` | Tier 2: 7-layer audit + **LLM-powered review** (DeepSeek V4) |
| `advanced_check.py` | Tier 3: 8 forensic modules — deep-analyzes confirmed findings |

## Usage

```python
from tiers import standard_once, agentic_once, advanced_once
r1 = standard_once()   # 5 layers, writes L1 findings
r2 = agentic_once()    # 7 layers + LLM review, writes L2
r3 = advanced_once()   # 7 modules + deep analysis, writes L3
```

## .env

Canonical location: `agentic_check/LLMs/.env`

## Session Log

| Date | Version | Changes |
|------|---------|---------|
| 2026-07-28 | 1.0.0 | Initial tiers module |
| 2026-07-28 | 2.0.0 | Dual-mode: run_once + start_monitoring |
| 2026-07-29 | 3.0.0 | Shared database with cross-tier flag levels |
| 2026-07-29 | 4.0.0 | LLM-powered review in agentic tier |
| 2026-07-29 | 4.1.0 | Merged config.py into database.py |
