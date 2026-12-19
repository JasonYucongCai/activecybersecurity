# Win-KeX (Kali on WSL) startup, TigerVNC fix and boxed window

## Verified environment

- Windows 11, WSL 2 distribution `kali-linux`, Linux user `pallas`.
- `kali-win-kex 3.1.5`, `tigervnc-standalone-server 1.16.2+dfsg-1`.
- Bundled Windows viewer: TigerVNC Viewer 1.12.0
  (`/usr/lib/win-kex/TigerVNC/win-kex-win-x64`), which still accepts the
  `VeNCrypt` security type.

## Problem and root cause

`kex --win -s` fails with "Win-KeX server (Win) is stopped" while the real
error is hidden by `>/dev/null 2>&1` in `/usr/bin/kex`. The server log
(`~/.config/tigervnc/<host>.localdomain:1.log`) shows:

```text
Config:      List parameter SecurityTypes: Invalid value 'VeNCrypt'
Unrecognized option: -SecurityTypes
(EE) Fatal server error:
(EE) Unrecognized option: -SecurityTypes
tigervncserver: /usr/bin/Xtigervnc exited with status 1
```

TigerVNC 1.16 removed `VeNCrypt` from the accepted `SecurityTypes` values
(`TLSVnc` is a VeNCrypt subtype and is accepted on its own), but Win-KeX
3.1.5 still passes `-SecurityTypes=VeNCrypt,TLSVnc` when starting the server.

## Related code in /usr/bin/kex

Line 239 starts the server (server argument uses `=`):

```bash
${VNCSRV} -useold -xstartup ${XSTARTUP} -SecurityTypes=VeNCrypt,TLSVnc ${SCREEN} >/dev/null 2>&1 </dev/null
```

Lines 451-457 set the default full-screen behaviour for the Windows viewer:

```bash
if [ -z ${MULTISCREEN} ]; then
    local FULLSCREEN="FullScreen=1"
else
    local FULLSCREEN="FullScreen=0 FullScreenAllMonitors=0"
fi
```

Line 463 starts the viewer:

```bash
${VNCCLIENT} -SecurityTypes VeNCrypt,TLSVnc -ReconnectOnError ${RECONN_ON_ERR} ${PASSWD} ${FULLSCREEN} ${HOST}${SCREEN} >/dev/null 2>&1 &
```

Lines 696-698 parse `-m/--multiscreen`:

```bash
-m|--multiscreen)
    MULTISCREEN=1
    XMULTIMONITORS="-nomultimonitors"
    shift
    ;;
```

## The fix

Only the server line (239) uses the equals form; the client lines (463 and
533) pass `VeNCrypt,TLSVnc` separately and the bundled viewer 1.12 accepts
them, so they are left unchanged.

```bash
sudo cp -n /usr/bin/kex /usr/bin/kex.bak
sudo sed -i 's#-SecurityTypes=VeNCrypt,TLSVnc#-SecurityTypes=TLSVnc#' /usr/bin/kex
grep -n SecurityTypes /usr/bin/kex
kex kill
kex --win -s
```

A `kali-win-kex` package update overwrites `/usr/bin/kex`; if the desktop
stops starting again, check `grep -n SecurityTypes /usr/bin/kex` and re-apply
the patch when `VeNCrypt` returns.

## Boxed window and second monitor

`kex --win` forces `FullScreen=1`, so the viewer locks to the current
monitor and cannot be moved. Options to run it in a movable window or on the
second screen:

1. Built-in windowed mode: `kex --win -s -m` (`--multiscreen`) sets
   `FullScreen=0`, giving a normal resizable window that can be dragged to
   the second monitor. Press `F8` inside the viewer for the full-screen
   toggle and other options.
2. Start the viewer directly with explicit geometry, e.g. on the second
   monitor whose desktop starts at X=2560:

   ```bash
   /usr/lib/win-kex/TigerVNC/win-kex-win-x64 \
     -SecurityTypes VeNCrypt,TLSVnc -passwd ~/.config/tigervnc/passwd \
     -FullScreen=0 -geometry 1600x900+2560+0 -DesktopSize 1920x1080 localhost:1
   ```

   `-geometry WxH+X+Y` positions the boxed window; `-DesktopSize WxH`
   resizes the remote desktop; `-RemoteResize=1` (default) also resizes it
   when the window is resized.
3. Full-screen on a chosen monitor instead of the current one:

   ```bash
   /usr/lib/win-kex/TigerVNC/win-kex-win-x64 \
     -SecurityTypes VeNCrypt,TLSVnc -passwd ~/.config/tigervnc/passwd \
     -FullScreen=1 -FullScreenMode=Selected -FullScreenSelectedMonitors=2 localhost:1
   ```

   `FullScreenMode=Selected` plus `FullScreenSelectedMonitors=2` selects the
   second monitor (`Current` is the default for `FullScreenMode`).

Validated on this machine (two 2560x1440 monitors; monitor 2 occupies
X=2560..5120, Y=0..1440):

- `--start --geometry "1600x900+2560+0" --desktop-size "1920x1080"` opened a
  boxed 1616x939 window (including border/title) at (2560,0).
- `--start --fullscreen-monitor 2` produced a borderless 2560x1440 window at
  (2560,0)-(5120,1440). Monitor numbers are 1-based as reported by Windows.

## Python helper

`start_kex_win.py` applies the fix idempotently and starts the server and
viewer. On this machine run it with the Windows interpreter from
`cyber_security`:

```powershell
& "$env:APPDATA\uv\python\cpython-3.13.18-windows-x86_64-none\python.exe" .\_representations\kex_win\start_kex_win.py --start --geometry "1600x900+2560+0" --desktop-size "1920x1080"
```

Other invocations:

```powershell
# status only
& "$env:APPDATA\uv\python\cpython-3.13.18-windows-x86_64-none\python.exe" .\_representations\kex_win\start_kex_win.py
# apply the patch only
& "$env:APPDATA\uv\python\cpython-3.13.18-windows-x86_64-none\python.exe" .\_representations\kex_win\start_kex_win.py --apply
# full-screen on monitor 2
& "$env:APPDATA\uv\python\cpython-3.13.18-windows-x86_64-none\python.exe" .\_representations\kex_win\start_kex_win.py --start --fullscreen-monitor 2
# stop server and viewer
& "$env:APPDATA\uv\python\cpython-3.13.18-windows-x86_64-none\python.exe" .\_representations\kex_win\start_kex_win.py --kill
```

The same script also runs inside Kali with `python3` (no virtual environment
needed); it uses local `/bin/sh` there.
