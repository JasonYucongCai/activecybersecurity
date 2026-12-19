# Kali Windows Core (`kali_win_core`)

`kali_win_core` manages the installed **Kali Linux WSL 2** distribution directly
through `wsl.exe`, without starting Win-KeX or a graphical desktop. It is the
control layer for the new Kali-based cybersecurity platform.

## Architecture

```mermaid
flowchart LR
    UI[PySide6 UI<br/>_representations/ui] -->|HTTP 127.0.0.1:8765| Core[Python core<br/>kali_core.py]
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
    maps live Kali tool categories to platform categories, caches the inventory
    and exposes a local HTTP JSON API.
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

## Run the Python core

From `cyber_security`:

```powershell
.\.venv\Scripts\python.exe .\_subsystem\kali_win_core\python\kali_core.py serve --host 127.0.0.1 --port 8765
```

Or use the helper script:

```powershell
.\_subsystem\kali_win_core\start_core.ps1
```

Useful CLI commands:

```powershell
.\.venv\Scripts\python.exe .\_subsystem\kali_win_core\python\kali_core.py status
.\.venv\Scripts\python.exe .\_subsystem\kali_win_core\python\kali_core.py sysinfo
.\.venv\Scripts\python.exe .\_subsystem\kali_win_core\python\kali_core.py categories
.\.venv\Scripts\python.exe .\_subsystem\kali_win_core\python\kali_core.py tools --category 01_reconnaissance
.\.venv\Scripts\python.exe .\_subsystem\kali_win_core\python\kali_core.py run -- nmap --version
```

## HTTP API

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/health` | Service health (`status`, `service`, `version`). |
| GET | `/api/status` | WSL/Kali reachability, sysinfo, tool totals and category count. |
| GET | `/api/sysinfo` | Kali system information from the C++ bridge. |
| GET | `/api/categories` | 16 categories with total/available/installed counts. |
| GET | `/api/tools?category=&search=&available=1` | Tool inventory, optionally filtered. |
| GET | `/api/packages` | Installed dpkg package names. |
| POST | `/api/refresh` | Invalidate the inventory cache and return status. |
| POST | `/api/wsl/start` | Ensure the Kali WSL distribution is running. |
| POST | `/api/run` | Execute `{"command": ["nmap", "--version"]}` in Kali. |

All endpoints return JSON and bind to localhost by default.

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `KALI_WIN_DISTRO` | `kali-linux` | WSL distribution name. |
| `KALI_WIN_USER` | `pallas` | Linux user used via `wsl.exe -u`. |
| `KALI_WIN_BRIDGE` | `/home/pallas/.local/bin/kali_bridge` | Bridge binary path inside Kali. |
| `KALI_CORE_HOST` | `127.0.0.1` | Core HTTP bind host. |
| `KALI_CORE_PORT` | `8765` | Core HTTP port. |

## Safety

The platform is intended for authorized security testing and lab use. The
command runner uses direct `execvp` with an explicit argument list (no shell
expansion) and bounds output, but it does not sandbox commands: anything run
there executes as the configured Kali user. The UI does not execute commands
automatically; commands are only sent when the operator explicitly runs them.
