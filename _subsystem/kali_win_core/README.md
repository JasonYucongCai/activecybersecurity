# Kali Windows Core (`kali_win_core`)

`kali_win_core` manages the installed **Kali Linux WSL 2** distribution directly
through `wsl.exe`, without starting Win-KeX or a graphical desktop. It is the
in-process Python library used by the PySide6 UI and the agent loops; there is
no local HTTP server, no TypeScript/React frontend.

## Architecture

```mermaid
flowchart LR
    UI[PySide6 UI<br/>_representations/ui] -->|direct import / in-process call| Core[Python core<br/>kali_core.py]
    Agent[cyber_agent/_loops<br/>OpenAI SDK agent] -->|direct import / in-process call| Core
    Core -->|wsl.exe -d kali-linux -u pallas --| Bridge[C++ native bridge<br/>/home/pallas/.local/bin/kali_bridge]
    Bridge --> Kali[Kali Linux WSL 2]
    Kali --> Inventory[dpkg status + Kali desktop entries]
```

### Components

- **C++ bridge** — `cpp/kali_bridge.cpp`
  - `--version`: bridge version JSON.
  - `--sysinfo`: distro, kernel, host, user, uptime, CPU count, load average,
    memory, root filesystem usage, installed package count and WSL identity.
  - `--tools`: parses `/usr/share/kali-menu/applications` and
    `/usr/share/applications` desktop entries, maps each installed tool by its
    `kali-*` categories, resolves the executable and reports `installed` /
    `available` status.
  - `--packages`: installed dpkg package inventory.
  - `--exec -- <command...>`: runs an explicit argv command inside Kali with
    bounded stdout/stderr (256 KiB each) and returns a JSON result.
- **Python core** — `python/kali_core.py`
  - Orchestrates WSL calls through `wsl.exe`, builds/repairs the bridge when
    missing, loads the 16 category definitions from `_tools/categories.json`,
    maps live Kali tool categories to platform categories and caches the
    inventory. Imported and called directly by the PySide6 UI and agent loops
    (`core_status`, `categories_payload`, `get_tools`, `run_command_text`,
    `refresh_core`, `write_manifests`, ...).
  - Uses only the Python standard library.
- **Build files** — `cpp/build_bridge.sh` (shell build used by the core) and
  `cpp/CMakeLists.txt`.

## Prerequisites

- Kali Linux installed as the WSL 2 distribution `kali-linux` with user
  `pallas` (override with `KALI_WIN_DISTRO` / `KALI_WIN_USER`).
- `g++` / `build-essential` inside Kali (installed in this workspace).
- The single project virtual environment at `cyber_security/.venv`.

## Build the C++ bridge

```powershell
wsl.exe -d kali-linux -u pallas -- /bin/sh "/mnt/d/20261016 Information Welfare System/IWS_Aresenal/cyber_security/_subsystem/kali_win_core/cpp/build_bridge.sh"
```

The binary is installed to `/home/pallas/.local/bin/kali_bridge`. The core
automatically runs this build when the bridge is missing.

## Use the Python core

No server is started. Import the module in-process:

```python
import sys
sys.path.insert(0, r"_subsystem/kali_win_core/python")
import kali_core

status = kali_core.core_status()
tools = kali_core.get_tools(category="01_reconnaissance")
result = kali_core.run_command_text("nmap --version")
```

CLI commands for diagnostics:

```powershell
.\.venv\Scripts\python.exe .\_subsystem\kali_win_core\python\kali_core.py status
.\.venv\Scripts\python.exe .\_subsystem\kali_win_core\python\kali_core.py sysinfo
.\.venv\Scripts\python.exe .\_subsystem\kali_win_core\python\kali_core.py categories
.\.venv\Scripts\python.exe .\_subsystem\kali_win_core\python\kali_core.py tools --category 01_reconnaissance
.\.venv\Scripts\python.exe .\_subsystem\kali_win_core\python\kali_core.py run -- nmap --version
```

### In-process API

| Function | Purpose |
| --- | --- |
| `core_status(force=False)` | WSL/Kali reachability, sysinfo, tool totals and category count. |
| `wsl_sysinfo()` | Kali system information from the C++ bridge. |
| `categories_payload(force=False)` | 16 categories with total/available/installed counts. |
| `get_tools(category=None, search=None, available_only=False)` | Tool inventory, optionally filtered. |
| `run_command_text(command, timeout=120.0)` | Execute a command string inside Kali. |
| `run_command(arguments, timeout=120.0)` | Execute an explicit argv list inside Kali. |
| `refresh_core()` | Invalidate the inventory cache and return status. |
| `write_manifests()` | Refresh `_tools/*/tools.json` manifests. |
| `start_wsl()` | Ensure the Kali WSL distribution is running. |

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `KALI_WIN_DISTRO` | `kali-linux` | WSL distribution name. |
| `KALI_WIN_USER` | `pallas` | Linux user used via `wsl.exe -u`. |
| `KALI_WIN_BRIDGE` | `/home/pallas/.local/bin/kali_bridge` | Bridge binary path inside Kali. |

## Safety

The platform is intended for authorized security testing and lab use. The
command runner uses direct `execvp` with an explicit argument list (no shell
expansion) and bounds output, but it does not sandbox commands: anything run
there executes as the configured Kali user. The UI does not execute commands
automatically; commands are only sent when the operator explicitly runs them.
