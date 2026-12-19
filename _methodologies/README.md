# Attack Methodologies

Executable Kali-based methodologies for **authorized** lab, CTF, or owned
systems only. Every step is bounded, rate-limited, and uses tools from the
`_tools` inventory (or standard Kali utilities) through the in-process
`kali_win_core` layer.

| Folder | Document | Runner | Purpose |
| --- | --- | --- | --- |
| `reconnaissance_01/` | [`reconnaissance_standard.md`](reconnaissance_01/reconnaissance_standard.md) | `run_recon.py` | Standard reconnaissance: scope, DNS/subdomains, host/port/service discovery, web/TLS fingerprinting. |
| `Attack_01/` | [`attack_01_standard.md`](Attack_01/attack_01_standard.md) | `run_attack_01.py` | Standard server/website attack method: fingerprint, content discovery, vuln scan, targeted validation, controlled exploitation. |
| `Attack_02/` | [`attack_02_advanced.md`](Attack_02/attack_02_advanced.md) | `run_attack_02.py` | Advanced chained attack method: evasion, deeper exploitation, credential access, lateral movement, privilege escalation, C2/persistence simulation. |

The three documents are also shown in the **Methodologies** tab of the PySide6
UI (`_representations/ui/kali_ui.py`).

The agentic orchestrator in `cyber_agent/_loops/orchestrator_loop.py` calls the
corresponding methodology agents (`reconnaissance`, `attack_01`, `attack_02`):

```powershell
.\.venv\Scripts\python.exe .\cyber_agent\_loops\run_orchestrator.py "Assess http://127.0.0.1" --authorized-lab --auto-attack-01
```

## Authorization gate

All runners refuse to execute commands unless `--authorized-lab` is supplied.
Confirm that the target is a lab, CTF, or system you own and are explicitly
authorized to test before running any step.
