"""Apply the Win-KeX/TigerVNC 1.16 fix and start the Kali desktop viewer.

Run with Windows Python (drives the ``kali-linux`` WSL distribution) or from a
Kali shell (uses the local system). Standard library only.
"""

from __future__ import annotations

import argparse
import shlex
import subprocess
import sys

DISTRO = "kali-linux"
KALI_USER = "pallas"
KEX = "/usr/bin/kex"
KEX_BACKUP = "/usr/bin/kex.bak"
VIEWER = "/usr/lib/win-kex/TigerVNC/win-kex-win-x64"
# Relative to the home directory; the launch command runs "cd ~" first so the
# path stays shell-quote safe without relying on $HOME expansion.
VIEWER_PASSWORD = ".config/tigervnc/passwd"
# Only the server line (line 239) uses the equals form. Client lines 463/533
# pass "VeNCrypt,TLSVnc" as a separate argument and are left unchanged.
BUGGY_SERVER_ARG = "-SecurityTypes=VeNCrypt,TLSVnc"
FIXED_SERVER_ARG = "-SecurityTypes=TLSVnc"


def run_kali(script: str, *, capture: bool = True) -> subprocess.CompletedProcess[str]:
    if sys.platform == "win32":
        command = ["wsl.exe", "-d", DISTRO, "-u", KALI_USER, "--", "/bin/sh", "-c", script]
    else:
        command = ["/bin/sh", "-c", script]
    return subprocess.run(command, text=True, capture_output=capture, check=False)


def kex_contains(pattern: str) -> bool:
    script = f"grep -F -q -- {shlex.quote(pattern)} {shlex.quote(KEX)}"
    return run_kali(script).returncode == 0


def patch_applied() -> bool:
    return kex_contains(FIXED_SERVER_ARG) and not kex_contains(BUGGY_SERVER_ARG)


def apply_fix() -> bool:
    if patch_applied():
        print("Win-KeX compatibility patch is already applied.")
        return True
    if not kex_contains(BUGGY_SERVER_ARG):
        print(
            f"{KEX} does not contain the expected server argument {BUGGY_SERVER_ARG}.",
            file=sys.stderr,
        )
        return False
    script = (
        f"sudo -n cp -n {shlex.quote(KEX)} {shlex.quote(KEX_BACKUP)} && "
        f"sudo -n sed -i 's#-SecurityTypes=VeNCrypt,TLSVnc#-SecurityTypes=TLSVnc#' "
        f"{shlex.quote(KEX)} && grep -n SecurityTypes {shlex.quote(KEX)}"
    )
    result = run_kali(script)
    if result.returncode != 0:
        print(
            "Could not patch /usr/bin/kex; run the commands from README.md in the Kali shell.",
            file=sys.stderr,
        )
        if result.stderr:
            print(result.stderr.strip(), file=sys.stderr)
        return False
    print(result.stdout.strip())
    if not patch_applied():
        print("Win-KeX compatibility patch verification failed.", file=sys.stderr)
        return False
    print("Win-KeX compatibility patch applied.")
    return True


def server_running() -> bool:
    result = run_kali(f"{shlex.quote(KEX)} --win --status")
    return "Win-KeX server (Win) is running" in f"{result.stdout}\n{result.stderr}"


def start_server() -> bool:
    if server_running():
        print("Win-KeX server (Win) is already running.")
        return True
    result = run_kali(f"{shlex.quote(KEX)} --win --start --verbose")
    if result.returncode != 0 or not server_running():
        print("Could not start the Win-KeX server (Win).", file=sys.stderr)
        for output in (result.stdout, result.stderr):
            if output and output.strip():
                print(output.strip(), file=sys.stderr)
        return False
    print("Win-KeX server (Win) is running.")
    return True


def launch_viewer(
    *,
    geometry: str | None = None,
    desktop_size: str | None = None,
    maximize: bool = False,
    fullscreen_monitor: int | None = None,
) -> int:
    args = [
        VIEWER,
        "-SecurityTypes",
        "TLSVnc",
        "-ReconnectOnError",
        "-passwd",
        VIEWER_PASSWORD,
    ]
    if fullscreen_monitor is not None:
        args += [
            "-FullScreen=1",
            "-FullScreenMode=Selected",
            f"-FullScreenSelectedMonitors={fullscreen_monitor}",
        ]
    else:
        args.append("-FullScreen=0")
        if maximize:
            args.append("-Maximize=1")
    if geometry:
        args += ["-geometry", geometry]
    if desktop_size:
        args += ["-DesktopSize", desktop_size]
    args.append("localhost:1")
    # setsid detaches the viewer from this short-lived WSL session. WSL tears
    # down the session as soon as wsl.exe exits, so keep it alive briefly while
    # the detached process starts; otherwise the viewer is killed before exec.
    command = (
        "cd ~ && setsid "
        + " ".join(shlex.quote(arg) for arg in args)
        + " >/dev/null 2>&1 </dev/null & sleep 2"
    )
    result = run_kali(command, capture=False)
    if result.returncode != 0:
        print("Could not launch the TigerVNC viewer.", file=sys.stderr)
    else:
        print("Launched boxed TigerVNC viewer with TLSVnc authentication.")
    return result.returncode


def kill_kex() -> int:
    result = run_kali(f"{shlex.quote(KEX)} --kill")
    if not server_running():
        print("Win-KeX server (Win) and viewer stopped.")
        return 0
    print(
        f"kex --kill returned exit code {result.returncode} and the server is still running.",
        file=sys.stderr,
    )
    if result.stderr and result.stderr.strip():
        print(result.stderr.strip(), file=sys.stderr)
    return result.returncode or 1


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Apply the TigerVNC 1.16 compatibility patch to /usr/bin/kex.",
    )
    parser.add_argument(
        "--start",
        action="store_true",
        help="Ensure the patch, start the server and open the viewer window.",
    )
    parser.add_argument("--kill", action="store_true", help="Stop the Win-KeX server and viewer.")
    parser.add_argument(
        "--geometry",
        help="Viewer window size and position, e.g. 1600x900+2560+0 for the second monitor.",
    )
    parser.add_argument("--desktop-size", help="Remote desktop size on connect, e.g. 1920x1080.")
    parser.add_argument("--maximize", action="store_true", help="Maximize the boxed viewer window.")
    parser.add_argument(
        "--fullscreen-monitor",
        type=int,
        help="Full-screen on a specific monitor instead of a boxed window.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.kill:
        return kill_kex()
    if args.apply and not apply_fix():
        return 1
    if args.start:
        if not apply_fix():
            return 1
        if not start_server():
            return 1
        return launch_viewer(
            geometry=args.geometry,
            desktop_size=args.desktop_size,
            maximize=args.maximize,
            fullscreen_monitor=args.fullscreen_monitor,
        )
    if not args.apply:
        patch_state = "applied" if patch_applied() else "not applied"
        server_state = "running" if server_running() else "stopped"
        print(f"Win-KeX compatibility patch: {patch_state}")
        print(f"Win-KeX server (Win): {server_state}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
