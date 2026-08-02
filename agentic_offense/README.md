# ⚔️ AgenticOffense — DeepSeek-Flash Counter-Strike Agent

The agentic wing of ActiveCyberOffense. A **DeepSeek Flash**-powered autonomous
agent that orchestrates legal counter-strikes against confirmed attackers —
including full **PowerShell** execution capability to neutralize the
attacker's foothold on this host.

```
agentic_offense/
├── __init__.py              OffenseAgent, run_agent, get_agent, ACP("offense")
├── __main__.py              CLI:  python -m agentic_offense "strike 1.2.3.4"
├── config.py                Config (deepseek-v4-flash, PS guardrails)
├── LLMs/
│   └── deepseek/provider.py DeepSeek Flash provider (thinking disabled)
├── weapons/
│   ├── __init__.py          15 tool schemas + dispatch (execute_tool)
│   ├── ipp_weapons.py       IPP: 15 BaseWeapons (4-stage, approval-gated)
│   ├── strike.py            counter-strike actions (block/sinkhole/report/…)
│   └── powershell.py        PowerShell executor + recon snippets
├── agent/
│   └── engine.py            OffenseEngine loop + HookSystem + ContextSummarizer
├── tools/api.py             IPP bridge (ipp_execute, weapon_names, schemas)
└── logs/                    (auto) powershell_history.log, agent_actions.log
```

### IPP (Information Processing Protocol) structure

Since v0.2 the offense agent runs natively on the shared `ipp/` framework:

- **15 weapons** are `BaseTool` subclasses (`weapons/ipp_weapons.py`) in the
  shared `ToolRegistry`. Dangerous weapons (`block`, `sinkhole`,
  `full_strike`, `powershell`) declare `requires_approval=True` — the
  **prepare** stage of the 4-stage pipeline gates execution on approval.
- **HookSystem** enforces the legal boundary: a `STOP`-event hook
  (`create_legal_boundary_hook`) detects hack-back intent in the model
  output and blocks the exit, injecting a corrective instruction.
- **ContextSummarizer** provides 3-level progressive compaction.
- **KnowledgeGraph (KGP)** records every weapon call (`tool_pre`/`tool_post`
  hooks) into `database/knowledge_graph.json`.
- **ACP**: the agent registers itself as `engine_id="offense"` (capability
  card: counter-strike, powershell, block, sinkhole, report, enrich, tarpit)
  — discoverable alongside the defense agent.

```python
from agentic_offense import ipp_execute
from ipp.pipeline import ToolContext

# 4-stage pipeline (approval-gated)
ipp_execute("powershell", {"script": "Get-Process"},
            ToolContext(user_approved=True))
```

---

## ⚖️ Legal Boundary

The agent is a **legal active-defense** agent. It may act only on:

- **This host** — Windows Firewall, hosts file, local processes/services,
  local network state, local listeners (via PowerShell).
- **Public passive APIs** — whois/RDAP, DNS, Shodan, GreyNoise.

It **refuses** to scan, exploit, or disrupt third-party systems (illegal
hacking-back). Its system prompt enforces this; no weapon reaches beyond the
defending host. Abuse reports are generated as files for **human review** —
never sent automatically.

---

## 🚀 Quick Start

```powershell
# prerequisites (already used by the platform):
#   openai (DeepSeek SDK), cyberoffensetools deps
python -m agentic_offense                      # interactive REPL
python -m agentic_offense "strike 85.203.45.37"
python -m agentic_offense --list-targets
python -m agentic_offense --status
```

### As a library

```python
from agentic_offense import OffenseAgent

agent = OffenseAgent()
reply = agent.chat("enrich 85.203.45.37 then block it")
print(reply)
```

### PowerShell capability

The agent has a `powershell` weapon (executes on **this** host) plus a
`local_recon` weapon with built-in snippets:

```
processes      → top CPU processes + path
network        → established/listening TCP state
listeners      → listening ports + owning process
firewall       → profile enable/status
services       → running services
dns_cache      → DNS client cache (C2 lookups)
hosts          → hosts-file entries (sinkholes)
suspicious_ps  → processes with encoded/obfuscated PowerShell
```

Guardrails (`Config.PS_DENY_PATTERNS`) block destructive host commands
(drive wipes, volume format, AV disable, shutdown) — override at your own risk.

---

## 🎯 Agent Weapons (15)

| Weapon | Action |
|--------|--------|
| `full_strike` | one-click playbook: enrich → block → sinkhole → report |
| `enrich` | passive OSINT (RDAP/ASN/DNS/Shodan/GreyNoise) |
| `block` / `unblock` | Windows Firewall IP/CIDR block (admin) |
| `sinkhole` / `unsinkhole` | hosts-file DNS sinkhole (admin) |
| `report` / `contact` | abuse report + ISP/CERT contact |
| `tarpit_start` / `tarpit_stop` | deception listener (port 4444) |
| `list_targets` | confirmed attackers from the defense DB |
| `status` | firewall/sinkhole/tarpit/DB state |
| `powershell` | arbitrary PowerShell on this host (logged, guarded) |
| `local_recon` | built-in read-only recon snippets |
| `ps_history` | recent PowerShell audit entries |

---

## 🔄 Portal Integration

The activecyberoffense portal (`cyberoffensetools/server.py`) exposes:

```
POST /api/agent    {"message": "strike 1.2.3.4"}  → {"reply": "..."}
```

plus an **Agentic Chat** panel in the portal UI, so the counter-strike agent
can be driven from the dashboard without touching the terminal.
