# Agentic loops (`cyber_agent/_loops`)

OpenAI SDK agentic loop that lets an LLM agent discover and run the available
Kali tools from `_tools` inside the installed Kali WSL distribution. It uses
`_subsystem/kali_win_core/python/kali_core.py` in-process (no local HTTP
server, no Win-KeX).

## Files

| File | Purpose |
| --- | --- |
| `agent_loop.py` | OpenAI SDK tool-calling loop (`run_agent`), supports chat-completions and responses API types and optional custom system prompt/tools/dispatcher. |
| `kali_tools.py` | OpenAI tool schemas + dispatcher: `list_kali_tools`, `run_kali_tool`, `run_kali_command`, `list_kali_categories`. Resolves tools from `_tools`/Kali inventory and executes them via `kali_core`. |
| `llm_config.py` | Loads provider/model/api key from `IWS_IPP_LLM_backend/.env.json` (secrets redacted from output) or `OPENAI_API_KEY` env vars. |
| `methodology_agents.py` | Methodology sub-agents `reconnaissance`, `attack_01`, and `attack_02`; loads the `_methodologies/*.md` documents into each agent's system prompt. |
| `orchestrator_loop.py` | Orchestrator agentic loop: supervisor tools `call_reconnaissance_agent` / `call_attack_01_agent` / `call_attack_02_agent`, plus `auto_execute_attack_01` (recon -> Attack_01 -> Attack_02). |
| `run_agent.py` | CLI entry point for the single agent loop. |
| `run_orchestrator.py` | CLI entry point for the orchestrator and automatic Attack_01 pipeline. |

## Prerequisites

- The single project venv at `cyber_security/.venv` with `openai` installed.
- Provider config in `IWS_IPP_LLM_backend/.env.json` (gitignored, contains real
  API keys) or environment variables (`OPENAI_API_KEY`, `OPENAI_BASE_URL`,
  `OPENAI_MODEL`).

## Usage

```powershell
# Inspect tool inventory available to the agent
.\.venv\Scripts\python.exe .\cyber_agent\_loops\run_agent.py --list-tools --category 01_reconnaissance

# Show selected provider/model (API key redacted)
.\.venv\Scripts\python.exe .\cyber_agent\_loops\run_agent.py --show-config

# Dry run: show tool schemas and available tool count without calling the API
.\.venv\Scripts\python.exe .\cyber_agent\_loops\run_agent.py --dry-run

# Run the agent against an authorized lab target
.\.venv\Scripts\python.exe .\cyber_agent\_loops\run_agent.py "Enumerate open TCP services on 127.0.0.1 using nmap and summarize" --authorized-lab --max-iterations 10
```

Python API:

```python
from cyber_agent._loops.agent_loop import run_agent

result = run_agent("List the available discovery tools and run nmap -sV 127.0.0.1", max_iterations=8)
print(result.final_answer)
```

## How the loop works

1. System prompt instructs the agent to use `_tools`-mapped Kali tools against
   authorized targets only.
2. The model receives the four OpenAI function tools (`list_kali_tools`,
   `run_kali_tool`, `run_kali_command`, `list_kali_categories`).
3. Each `tool_call` is dispatched through `kali_tools.dispatch`, which calls
   `kali_core` in-process; output is bounded/clipped before being returned.
4. Tool results are appended to the conversation and the loop continues until
   the model returns a final answer or `max_iterations` is reached.

## Orchestrator and methodology agents

The orchestrator loop coordinates three methodology sub-agents whose
instructions come from the documents under `_methodologies/`:

| Agent id | Methodology document | Runner |
| --- | --- | --- |
| `reconnaissance` | `_methodologies/reconnaissance_01/reconnaissance_standard.md` | `run_recon.py` |
| `attack_01` | `_methodologies/Attack_01/attack_01_standard.md` | `run_attack_01.py` |
| `attack_02` | `_methodologies/Attack_02/attack_02_advanced.md` | `run_attack_02.py` |

```powershell
# List the methodology agents
.\.venv\Scripts\python.exe .\cyber_agent\_loops\run_orchestrator.py --list-methodologies

# Automatically execute Attack_01: reconnaissance -> attack_01 -> attack_02
.\.venv\Scripts\python.exe .\cyber_agent\_loops\run_orchestrator.py "http://127.0.0.1" --authorized-lab --auto-attack-01

# Skip the Attack_02 phase
.\.venv\Scripts\python.exe .\cyber_agent\_loops\run_orchestrator.py "http://127.0.0.1" --authorized-lab --auto-attack-01 --no-attack-02

# Supervisor mode: the LLM decides which sub-agent tools to call
.\.venv\Scripts\python.exe .\cyber_agent\_loops\run_orchestrator.py "Run the standard Attack 01 workflow on http://127.0.0.1" --authorized-lab
```

Python API:

```python
from cyber_agent._loops.orchestrator_loop import auto_execute_attack_01, run_orchestrator

result = auto_execute_attack_01("http://127.0.0.1", include_attack_02=True)
print(result.final_answer)
```

## Safety

- The CLIs require `--authorized-lab` before running.
- `run_kali_tool` only runs tools that are currently `available` in Kali.
- `run_kali_command` uses `/bin/sh -c` inside Kali for pipelines; only use it
  against systems you are authorized to test.
- Methodology runners refuse to execute without `--authorized-lab`; use
  `--dry-run` to preview commands.
