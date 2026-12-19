# Kali Platform UI (PySide6)

The PySide6 desktop UI displays the Kali WSL cybersecurity platform. It talks
only to the `_subsystem/kali_win_core` HTTP service and reflects the available
Kali tools discovered by the C++ bridge once the core has been started.

## Features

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
- Command runner that sends explicit commands to `/api/run` inside Kali.
- **Start Core** button that launches `kali_core.py serve` with the project
  venv when the service is not running.

## Run

Use the single project virtual environment at `cyber_security/.venv` (the only
`.venv` in this repository):

```powershell
# Option A: start the core separately
.\.venv\Scripts\python.exe .\_subsystem\kali_win_core\python\kali_core.py serve --host 127.0.0.1 --port 8765

# Then launch the UI
.\.venv\Scripts\python.exe .\_representations\ui\kali_ui.py --core-url http://127.0.0.1:8765
```

Or launch the UI directly; it will show **Core offline** and offer the
**Start Core** button:

```powershell
.\.venv\Scripts\python.exe .\_representations\ui\kali_ui.py
```

Windows helper:

```powershell
.\_representations\ui\run_ui.ps1
```

Smoke test (offscreen, loads data from a running core):

```powershell
$env:QT_QPA_PLATFORM = "offscreen"
.\.venv\Scripts\python.exe .\_representations\ui\kali_ui.py --smoke-test
```

## Files

- `kali_ui.py` — PySide6 main window.
- `core_client.py` — standard-library HTTP client for `kali_win_core`.

The UI never invokes `kex`, Win-KeX or a VNC viewer; WSL/Kali management goes
through the core service only.
