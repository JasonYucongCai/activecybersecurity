# Start Kali Linux on WSL

This launcher starts the installed WSL distribution named `kali-linux`. On
this machine, run from the `cyber_security` directory in Windows PowerShell:

```powershell
& "$env:APPDATA\uv\python\cpython-3.13.18-windows-x86_64-none\python.exe" .\_subsystem\system_start\start_kali.py
```

The script requires Python and WSL on Windows and uses only the Python standard
library; no virtual environment or package installation is needed. If Python
is available on `PATH`, `python .\_subsystem\system_start\start_kali.py` also
works. WSL errors are reported and result in a nonzero exit code.

Check the distribution state or open an interactive shell with:

```powershell
wsl.exe --list --verbose
wsl.exe --distribution kali-linux
```

The launcher runs a short command and exits; WSL can stop the distribution
automatically when it is idle. Opening an interactive shell keeps a session
active until it is closed. The installed distribution currently defaults to
the `root` user; the launcher does not change that configuration.

## Win-KeX GUI startup

After starting the shell (for example with `wsl.exe --distribution kali-linux`),
start the graphical desktop with:

```bash
kex --passwd   # first time only; VNC passwords are limited to 8 characters
kex --win -s
```

Check with `kex --win --status`. `kex --win --start --verbose` shows startup
errors that `kex --win -s` hides.

### TigerVNC 1.16 compatibility patch

`kali-win-kex` 3.1.5 passes the removed `VeNCrypt` security type to TigerVNC
1.16.2, so the server exits with code 255 and the log reports
`Invalid value 'VeNCrypt'`. The local fix changes only the server argument on
line 239 of `/usr/bin/kex` (client lines 463 and 533 are left unchanged):

```bash
sudo cp -n /usr/bin/kex /usr/bin/kex.bak
sudo sed -i 's#-SecurityTypes=VeNCrypt,TLSVnc#-SecurityTypes=TLSVnc#' /usr/bin/kex
grep -n SecurityTypes /usr/bin/kex
kex kill
kex --win -s
```

A `kali-win-kex` package update replaces `/usr/bin/kex`; if the desktop fails
to start again, check `grep -n SecurityTypes /usr/bin/kex` and re-apply the
patch if `VeNCrypt` is back.

For the automated patch helper and for boxed-window or second-monitor launch
options, see [`../../_representations/kex_win/README.md`](../../_representations/kex_win/README.md).
