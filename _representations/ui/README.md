# Kali Platform UI (PySide6)

The PySide6 desktop UI displays the Kali WSL cybersecurity platform. It
imports `_subsystem/kali_win_core/python/kali_core.py` directly in-process and
reflects the available Kali tools discovered by the C++ bridge. There is no
local HTTP server and no TypeScript/React frontend.

## Features

- **Methodologies tab** displaying the three executable methodology documents:
  - Reconnaissance standard (`_methodologies/reconnaissance_01/reconnaissance_standard.md`)
  - Attack 01 standard server/website (`_methodologies/Attack_01/attack_01_standard.md`)
  - Attack 02 advanced server/website (`_methodologies/Attack_02/attack_02_advanced.md`)

  The tab renders the markdown, shows the associated Python runner script and
  dry-run command, supports reloading, and can open the document in the
  default editor. The same methodologies drive the `reconnaissance`,
  `attack_01`, and `attack_02` agents in `cyber_agent/_loops`.
- **OWASP Resources tab** listing the 227 OWASP Vulnerable Web Applications
  Directory (VWAD) apps/labs plus the 5 openly hosted practice websites from
  [`_spear/owasp`](../../_spear/owasp/README.md), with search, collection
  filter, details panel and "Open selected URL" / "Open VWAD" buttons.
- Live core connection status and Kali system summary (distro, kernel, user,
  host, categories, tools found/available/installed).
- The 16 MITRE-aligned Kali tool categories created under `_tools`.
- Searchable and filterable tool table showing tool name, package, resolved
  command, installed/available status, platform category and description.
- Tool detail panel with the underlying Kali desktop `Exec` entry.
- Command runner that executes explicit commands inside Kali via the
  in-process `kali_core.run_command_text`.

## Run

Use the single project virtual environment at `cyber_security/.venv` (the only
`.venv` in this repository):

```powershell
.\.venv\Scripts\python.exe .\_representations\ui\kali_ui.py
```

Windows helper:

```powershell
.\_representations\ui\run_ui.ps1
```

Smoke test (offscreen, loads data directly from `kali_core`):

```powershell
$env:QT_QPA_PLATFORM = "offscreen"
.\.venv\Scripts\python.exe .\_representations\ui\kali_ui.py --smoke-test
```

## Files

- `kali_ui.py` — PySide6 main window (imports `kali_core` in-process).

The UI never invokes `kex`, Win-KeX or a VNC viewer; WSL/Kali management goes
through `kali_win_core` only.
