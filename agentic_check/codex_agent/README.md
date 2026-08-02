# Codex Agent Engine

The original Codex agent engine — 19-tool architecture with fixed system prompt. Maintained for backward compatibility and integrated into the ActiveCyberDefense Agentic tier for autonomous threat investigation.

## Architecture

| File | Role |
|------|------|
| `__init__.py` | Package init |
| `engine.py` | CodexEngine: agentic loop, system prompt, context compaction, MCP bridge |

## 19 Tools

Shell, file read/write, directory listing, file search by glob, regex grep, patch apply, image view, current time, planning, user input, sub-agent spawn/wait/list/cancel, Pushover notifications, persistent memory read/write, web search.

## Public API

```python
from agents.codex.api import CodexEngine
engine = CodexEngine(model="deepseek-v4-flash")
engine.chat("Create a file")
```

## Session Log

| Date | Version | Changes |
|------|---------|---------|
| 2026-07-28 | 0.1.0 | Initial codex agent engine |
| 2026-07-29 | 0.1.1 | Connected to LLMs/deepseek provider via config.py bridge |
| 2026-07-29 | 0.1.2 | Integrated into ActiveCyberDefense agentic tier |
| 2026-08-02 | 0.2.0 | Aegis defense prompt; thinking events; final-event streaming |
