# Kali Tool Categories

This directory contains the 16 top-level Kali Linux tool categories used by
`kali_win_core` and the PySide6 UI. The folder names follow Kali Linux 2026.4's
MITRE ATT&CK-aligned menu (`applications-merged/kali-applications.menu`):

| # | Folder | Kali menu name |
| --- | --- | --- |
| 1 | `01_reconnaissance` | 01 - Reconnaissance |
| 2 | `02_resource_development` | 02 - Resource Development |
| 3 | `03_initial_access` | 03 - Initial Access |
| 4 | `04_execution` | 04 - Execution |
| 5 | `05_persistence` | 05 - Persistence |
| 6 | `06_privilege_escalation` | 06 - Privilege Escalation |
| 7 | `07_defense_evasion` | 07 - Defense Evasion |
| 8 | `08_credential_access` | 08 - Credential Access |
| 9 | `09_discovery` | 09 - Discovery |
| 10 | `10_lateral_movement` | 10 - Lateral Movement |
| 11 | `11_collection` | 11 - Collection |
| 12 | `12_command_and_control` | 12 - Command and Control |
| 13 | `13_exfiltration` | 13 - Exfiltration |
| 14 | `14_impact` | 14 - Impact |
| 15 | `15_forensics` | 15 - Forensics |
| 16 | `16_services_and_other_tools` | 16 - Services and Other Tools |

`categories.json` maps each platform folder to Kali desktop category slugs and
related Kali metapackages. Each folder contains a README describing that
category. Tools themselves are installed inside the Kali Linux WSL
distribution (`kali-linux-everything` installs the complete Kali tool set) and
are discovered live by `_subsystem/kali_win_core/cpp/kali_bridge.cpp`.

## Install the complete Kali tool set

From Windows PowerShell:

```powershell
wsl.exe -d kali-linux -u pallas -- /bin/sh -c "sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends kali-linux-everything"
```

Verify after installation:

```powershell
.\.venv\Scripts\python.exe .\_subsystem\kali_win_core\python\kali_core.py status
.\.venv\Scripts\python.exe .\_subsystem\kali_win_core\python\kali_core.py categories
```
