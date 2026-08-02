# ⚔️ ActiveCyberOffense — Counter-Strike Toolkit

**One-click counter-measures against confirmed attackers.**

This folder is the offensive wing of the ActiveCybersecurity platform. When the
defense tiers (Standard / Agentic / Advanced) confirm an attacker — e.g. a brute-
forcing IP or a phishing domain — the agent can launch a **one-click counter-
strike** against that target from the offense command portal.

```
http://127.0.0.1:8765   ← defense dashboard (run_ui.py)
        │  tab: ⚔️ activecyberoffense (iframe portal)
        ▼
http://127.0.0.2:8766   ← offense command portal (cyberoffensetools/server.py)
        │
        ├─ tools/blocklist.py    firewall IP block        (netsh)
        ├─ tools/sinkhole.py     DNS sinkhole of domain   (hosts file)
        ├─ tools/abuse_report.py ISP/CERT abuse report    (RDAP)
        ├─ tools/osint.py        passive enrichment       (whois/DNS/Shodan/GreyNoise)
        ├─ tools/tarpit.py       deception tarpit         (local listener)
        ├─ tools/db_bridge.py    attacker targets ← defense DB
        ├─ tools/ipp_tools.py    IPP: 11 strike BaseTools (4-stage pipeline)
        └─ tools/api.py          unified public interface (flat + IPP dispatch)
```

### IPP (Information Processing Protocol) structure

Since v0.2 the toolkit runs on the shared `ipp/` framework:

- **11 strike tools** are `BaseTool` subclasses registered in the shared
  `ToolRegistry` (side-effect on import) — see `tools/ipp_tools.py`.
- Every tool executes the **4-stage pipeline**: `resolve → validate →
  prepare → invoke`. Dangerous tools (`block`, `sinkhole`, `unblock`,
  `unsinkhole`) declare `requires_approval=True` so the `prepare` stage
  gates execution on user approval.
- `StrikeEngine` records **every strike into the KnowledgeGraph (KGP)** —
  `database/knowledge_graph.json` — building an attacker-relation graph.
- Aggregate protocol state: `GET http://127.0.0.2:8766/api/ipp`.

```python
from cyberoffensetools.tools.api import execute, tool_names, summary
from ipp.pipeline import ToolContext

# run the 4-stage pipeline (approval-gated)
result = execute("enrich", {"target": "85.203.45.37"}, ToolContext())
result = execute("block", {"target": "85.203.45.37"},
                 ToolContext(user_approved=True))   # prepare gate passed

# or via the engine's IPP path
import cyberoffensetools as aco
aco.run_action("ipp:enrich", target="85.203.45.37")
```

---

## ⚖️ Legal Boundary — IMPORTANT

The toolkit implements **legal active-defense countermeasures only**:

| ✅ Legal (included) | ❌ Illegal / excluded (hacking back) |
|---|---|
| Block attacker IP at **your own** firewall | Scanning/exploiting attacker systems |
| Sinkhole malicious domains on **your own** hosts file | DDoS or flooding attacker infra |
| File abuse reports with the attacker's ISP/CERT | Credential theft / account takeover |
| Passive OSINT via public APIs | Planting malware / backdoors |
| Deception tarpit on **your own** listener | Lateral movement into attacker networks |

"Hacking back" — accessing or disrupting a third party's systems without
authorization — is a federal crime in most jurisdictions (e.g. US CFAA, UK
Computer Misuse Act) even when aimed at an attacker. **Never point these tools
at systems you do not own.** Use only against targets your own platform
detected attacking your infrastructure, and keep the audit log as evidence.

---

## 🚀 Quick Start

```powershell
# 1) Install permissive-licensed dependencies
pip install -r cyberoffensetools/requirements.txt

# 2) Add API keys (optional — toolkit degrades gracefully without them)
#    Edit agentic_check/LLMs/.env and add:
#    SHODAN_API_KEY=...
#    GREYNOISE_API_KEY=...
#    ABUSEIPDB_API_KEY=...
#    OTX_API_KEY=...
#    VIRUSTOTAL_API_KEY=...

# 3) Run the whole platform (defense + offense portals)
python run_ui.py
#    Defense : http://127.0.0.1:8765
#    Offense : http://127.0.0.2:8766  (also embedded as a tab in the defense UI)

# Or run the offense portal standalone:
python -m cyberoffensetools.server --port 8766
```

> ⚠️ Firewall blocking and hosts-file sinkholing require **Administrator**
> privileges. Run the terminal as admin to enable those two actions.

---

## 🎯 Counter-Strike Actions (one-click)

| Action | What it does | Legal basis |
|--------|--------------|-------------|
| `full_strike` | Enrich → Block → Sinkhole (if domain) → Abuse report (+optional tarpit) | Full playbook |
| `enrich` | Passive OSINT: whois/RDAP, DNS PTR/A/TXT, Shodan ports, GreyNoise classification | Public APIs |
| `block` | Windows Firewall inbound block of the attacker IP/CIDR | Self-defense |
| `sinkhole` | Redirect attacker domain → 0.0.0.0 in hosts file | Self-defense |
| `report` | Draft a formal abuse report with the attacker's ISP/CERT | Abuse reporting |
| `contact` | Find the upstream org + abuse email (RDAP) | Public registry |
| `tarpit_start` / `tarpit_stop` | Deception listener that stalls attacker connections | Self-defense |
| `unblock` / `unsinkhole` | Revert a countermeasure | Self-defense |

### Portal API

```http
POST /api/strike
Content-Type: application/json

{"action": "full_strike", "target": "85.203.45.37", "note": "brute-force 4625"}

GET /api/targets     # confirmed attacker IPs pulled from the defense DB
GET /api/status      # firewall blocks, sinkholes, tarpit, DB summary
GET /api/log         # strike audit log (cyberoffensetools/logs/strike_log.jsonl)
GET /api/health
```

### Agent integration (codex / DeepSeek)

The engine exposes one function the agent can call when the defense tiers
confirm a finding:

```python
from cyberoffensetools import run_action

result = run_action("full_strike", target="1.2.3.4",
                    note="port-scan flagged by standard tier")
print(result["completed"], result["failed"])
```

---

## 📁 Layout

```
cyberoffensetools/
├── __init__.py            exports: StrikeEngine, run_action, get_log
├── config.py              canonical .env loader (agentic_check/LLMs/.env)
├── engine.py              StrikeEngine orchestrator + audit log + KGP recording
├── server.py              command portal on 127.0.0.2:8766 (+/api/ipp, /api/agent)
├── requirements.txt       permissive-licensed deps (MIT/BSD/ISC/Apache)
├── README.md              this file
├── tools/
│   ├── __init__.py        flat functions + IPP side-effect registration
│   ├── api.py             unified public interface (flat + IPP execute)
│   ├── ipp_tools.py       IPP BaseTool subclasses (11 tools, 4-stage pipeline)
│   ├── blocklist.py       Windows Firewall IP/CIDR block (netsh)
│   ├── sinkhole.py        hosts-file DNS sinkhole + backup
│   ├── abuse_report.py    RDAP abuse contact + formal report generator
│   ├── osint.py           passive enrichment (dnspython/ipwhois/shodan/greynoise)
│   ├── tarpit.py          local TCP deception tarpit
│   └── db_bridge.py       reads confirmed targets from database/findings.json
├── data/                  (auto) hosts backups + generated abuse reports
└── logs/                  (auto) strike_log.jsonl audit trail
```

---

## 📦 Dependencies & Licenses (all permissive — no copyleft)

| Package | License | Use |
|---------|---------|-----|
| `dnspython` | **ISC** | DNS resolution, PTR, sinkhole validation |
| `ipwhois` | **BSD-2-Clause** | RDAP/whois, ASN, abuse contact discovery |
| `shodan` | **MIT** | passive attacker-device intelligence |
| `greynoise` | **MIT** | noise-vs-malicious classification |
| `requests` | **Apache-2.0** | HTTP to AbuseIPDB / OTX / web lookups |
| `impacket` | **Apache-2.0 (modified)** | advanced protocol analysis |
| `yara-python` | **Apache-2.0** | pattern matching on attacker artifacts |
| `mitmproxy` | **MIT** | optional HTTP replay / interception |
| `psutil` | **BSD-3-Clause** | shared system metrics |

Deliberately excluded (copyleft or attack-oriented): `nmap` (GPL), `masscan`
(AGPL), `scapy` (GPL), `wireshark` (GPL), `metasploit` payloads, C2 implants.

---

## 🔄 Lifecycle

```
Defense tiers flag  →  Agentic LLM confirms (L2)  →  target enters offense DB
        │
        ▼
Offense portal:  one-click ⚔️ STRIKE
        │
        ├─ enrich    (know your adversary)
        ├─ block     (cut the channel at your firewall)
        ├─ sinkhole  (kill the C2/phishing domain locally)
        ├─ report    (let the upstream ISP/CERT remediate)
        └─ tarpit    (waste the attacker's time)
        │
        ▼
Audit log (strike_log.jsonl)  →  evidence for law enforcement if needed
```

---

## ⚠️ Operational Notes

- **Administrator rights** are required for `block` and `sinkhole`.
- The hosts file is **backed up** to `data/hosts.backup.*` before each write.
- Firewall rules are named `ACO-BLOCK-<ip>` and can be listed/removed via
  the portal or `netsh advfirewall firewall show rule name=ACO-BLOCK-all`.
- All strikes are logged with timestamps — keep this log as evidence.
- The toolkit never phones home and never sends abuse emails automatically;
  reports are generated as files + mailto links for human review.
