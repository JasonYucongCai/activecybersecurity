# IWS Cyber Security Arsenal

## Kali Windows cybersecurity platform

The current platform is built on the installed **Kali Linux WSL 2**
distribution. It uses a C++ native bridge and Python core service in
[`_subsystem/kali_win_core`](_subsystem/kali_win_core/README.md), a PySide6 UI
in [`_representations/ui`](_representations/ui/README.md), and 16 Kali tool
categories under [`_tools`](_tools/README.md). It does not use Win-KeX.

```powershell
# Start the Python core service
.\_subsystem\kali_win_core\start_core.ps1

# In another terminal, start the PySide6 UI
.\_representations\ui\run_ui.ps1
```

Both scripts use the single project virtual environment at `cyber_security/.venv`.
Install the complete Kali tool set with:

```powershell
wsl.exe -d kali-linux -u pallas -- /bin/sh -c "sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends kali-linux-everything"
```

## Legacy local evidence workbench

A local Rust workbench for reviewing supplied security evidence. It supports
directory inventories, digest comparisons, deterministic snapshot review, and
static inspection of a selected PE file. It does not collect live host state.

**[Setup and operation](SETUP_AND_OPERATION.md)** | [Scope and workflow](cyber_security_arsenal.md) | [License](LICENSE)

![Cyber Security Workbench showing the local evidence review workflow](cyber_security_representations/screenshots/workbench.png)

![Cyber Security Report Viewer ready to open a local review report](cyber_security_representations/screenshots/report-viewer.png)

The screenshots show the standalone interfaces, not findings about a real host.