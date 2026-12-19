#!/usr/bin/env python3
"""Kali WSL core service.

Python orchestration layer that controls the installed Kali Linux WSL
distribution through wsl.exe and the compiled C++ native bridge. No Win-KeX or
desktop environment is required. Runs on Windows Python or directly inside Kali.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

VERSION = "1.0.0"
SERVICE = "kali_win_core"
DEFAULT_DISTRO = os.environ.get("KALI_WIN_DISTRO", "kali-linux")
DEFAULT_USER = os.environ.get("KALI_WIN_USER", "pallas")
DEFAULT_BRIDGE = os.environ.get("KALI_WIN_BRIDGE", "/home/pallas/.local/bin/kali_bridge")
DEFAULT_HOST = os.environ.get("KALI_CORE_HOST", "127.0.0.1")
DEFAULT_PORT = int(os.environ.get("KALI_CORE_PORT", "8765"))
REPO_ROOT = Path(__file__).resolve().parents[3]
TOOLS_ROOT = REPO_ROOT / "_tools"
CATEGORIES_FILE = TOOLS_ROOT / "categories.json"
BUILD_SCRIPT = Path(__file__).resolve().parents[1] / "cpp" / "build_bridge.sh"

_CACHE_LOCK = threading.Lock()
_INVENTORY_CACHE: dict[str, Any] = {"timestamp": 0.0, "data": None}
_CACHE_TTL_SECONDS = 15.0


class WslError(RuntimeError):
    """Raised when a WSL or native bridge call fails."""


def is_windows() -> bool:
    return sys.platform == "win32"


def windows_to_wsl_path(path: Path) -> str:
    if not is_windows():
        return str(path)
    raw = str(path.resolve())
    if len(raw) >= 2 and raw[1] == ":":
        drive = raw[0].lower()
        rest = raw[2:].replace("\\", "/")
        return f"/mnt/{drive}{rest}"
    return raw.replace("\\", "/")


def run_wsl(arguments: list[str], timeout: float = 60.0, capture: bool = True) -> subprocess.CompletedProcess[str]:
    if is_windows():
        command = ["wsl.exe", "-d", DEFAULT_DISTRO, "-u", DEFAULT_USER, "--"] + arguments
    else:
        command = arguments
    try:
        return subprocess.run(
            command,
            text=True,
            capture_output=capture,
            timeout=timeout,
            check=False,
            encoding="utf-8",
            errors="replace",
        )
    except subprocess.TimeoutExpired as exc:
        raise WslError(f"WSL command timed out after {timeout:g}s: {arguments[:2]}") from exc
    except OSError as exc:
        raise WslError(f"Could not run WSL: {exc}") from exc


def bridge_call(flag: str, extra: list[str] | None = None, timeout: float = 120.0, allow_nonzero: bool = False) -> dict[str, Any]:
    arguments = [DEFAULT_BRIDGE, flag]
    if extra:
        arguments += extra
    result = run_wsl(arguments, timeout=timeout)
    stdout = (result.stdout or "").strip()
    if not stdout:
        message = (result.stderr or "").strip() or f"bridge returned exit code {result.returncode}"
        raise WslError(message)
    try:
        payload = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise WslError(f"Bridge returned invalid JSON: {stdout[:200]}") from exc
    if result.returncode != 0 and not allow_nonzero:
        raise WslError(payload.get("error") or (result.stderr or "").strip() or f"bridge exited {result.returncode}")
    return payload


def bridge_available() -> bool:
    try:
        payload = bridge_call("--version", timeout=15.0)
        return payload.get("bridge") == SERVICE
    except WslError:
        return False


def build_bridge() -> str:
    script = windows_to_wsl_path(BUILD_SCRIPT)
    result = run_wsl(["/bin/sh", script], timeout=180.0)
    if result.returncode != 0:
        raise WslError((result.stderr or result.stdout or "bridge build failed").strip())
    return (result.stdout or "").strip()


def ensure_bridge(build_if_missing: bool = True) -> bool:
    if bridge_available():
        return True
    if not build_if_missing:
        return False
    build_bridge()
    return bridge_available()


def load_categories() -> list[dict[str, Any]]:
    if not CATEGORIES_FILE.exists():
        return []
    payload = json.loads(CATEGORIES_FILE.read_text(encoding="utf-8"))
    categories = payload.get("categories", payload if isinstance(payload, list) else [])
    return sorted(categories, key=lambda item: item.get("order", item.get("id", "")))


def get_inventory(force: bool = False) -> dict[str, Any]:
    now = time.time()
    with _CACHE_LOCK:
        cached = _INVENTORY_CACHE["data"]
        if not force and cached is not None and now - _INVENTORY_CACHE["timestamp"] < _CACHE_TTL_SECONDS:
            return cached
    raw = bridge_call("--tools", timeout=120.0)
    categories = load_categories()
    for tool in raw.get("tools", []):
        tool_categories = set(tool.get("categories", []))
        matched: list[str] = []
        for category in categories:
            if tool_categories.intersection(category.get("kali_categories", [])):
                matched.append(category["id"])
        tool["category_ids"] = matched or ["16_services_and_other_tools"]
    raw["category_counts"] = count_categories(raw.get("tools", []), categories)
    with _CACHE_LOCK:
        _INVENTORY_CACHE["timestamp"] = time.time()
        _INVENTORY_CACHE["data"] = raw
    return raw


def invalidate_cache() -> None:
    with _CACHE_LOCK:
        _INVENTORY_CACHE["timestamp"] = 0.0
        _INVENTORY_CACHE["data"] = None


def count_categories(tools: list[dict[str, Any]], categories: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    counts: dict[str, dict[str, int]] = {
        category["id"]: {"total": 0, "available": 0, "installed": 0} for category in categories
    }
    for tool in tools:
        for category_id in tool.get("category_ids", []):
            entry = counts.setdefault(category_id, {"total": 0, "available": 0, "installed": 0})
            entry["total"] += 1
            if tool.get("available"):
                entry["available"] += 1
            if tool.get("installed"):
                entry["installed"] += 1
    return counts


def get_categories(force: bool = False) -> list[dict[str, Any]]:
    inventory = get_inventory(force)
    counts = inventory.get("category_counts", {})
    categories = []
    for category in load_categories():
        entry = dict(category)
        entry.update(counts.get(category["id"], {"total": 0, "available": 0, "installed": 0}))
        categories.append(entry)
    return categories


def get_tools(
    category: str | None = None,
    search: str | None = None,
    available_only: bool = False,
    force: bool = False,
) -> dict[str, Any]:
    inventory = get_inventory(force)
    tools = inventory.get("tools", [])
    query = (search or "").strip().lower()
    filtered: list[dict[str, Any]] = []
    for tool in tools:
        if category and category not in tool.get("category_ids", []):
            continue
        if available_only and not tool.get("available"):
            continue
        if query:
            haystack = " ".join(
                str(tool.get(field, ""))
                for field in ("id", "name", "comment", "command", "package", "exec")
            ).lower()
            if query not in haystack:
                continue
        filtered.append(tool)
    return {
        "total": len(filtered),
        "available": sum(1 for tool in filtered if tool.get("available")),
        "installed": sum(1 for tool in filtered if tool.get("installed")),
        "tools": filtered,
    }


def wsl_sysinfo() -> dict[str, Any]:
    return bridge_call("--sysinfo", timeout=30.0)


def core_status(force: bool = False) -> dict[str, Any]:
    status: dict[str, Any] = {
        "service": SERVICE,
        "version": VERSION,
        "distro": DEFAULT_DISTRO,
        "user": DEFAULT_USER,
        "bridge": DEFAULT_BRIDGE,
        "timestamp": time.time(),
        "reachable": False,
        "bridge_available": False,
    }
    if not ensure_bridge(build_if_missing=True):
        status["error"] = "Kali native bridge is unavailable"
        return status
    try:
        status["sysinfo"] = wsl_sysinfo()
        inventory = get_inventory(force)
        status["reachable"] = True
        status["bridge_available"] = True
        status["tools_total"] = inventory.get("total", 0)
        status["tools_available"] = inventory.get("available", 0)
        status["tools_installed"] = inventory.get("installed", 0)
        status["categories"] = len(load_categories())
    except WslError as exc:
        status["error"] = str(exc)
    return status


def run_command(arguments: list[str], timeout: float = 120.0) -> dict[str, Any]:
    if not arguments:
        raise WslError("No command supplied")
    if len(arguments) > 64:
        raise WslError("Too many arguments (max 64)")
    for argument in arguments:
        if len(argument) > 4096 or "\x00" in argument:
            raise WslError("Invalid argument")
    payload = bridge_call("--exec", ["--"] + arguments, timeout=timeout, allow_nonzero=True)
    payload["command"] = arguments
    return payload


def write_manifests() -> dict[str, Any]:
    """Write a live tools.json manifest into each _tools/<category> folder."""
    inventory = get_inventory(force=True)
    categories = get_categories()
    written: list[dict[str, Any]] = []
    for category in categories:
        folder = TOOLS_ROOT / category["id"]
        folder.mkdir(parents=True, exist_ok=True)
        tools = []
        for tool in inventory.get("tools", []):
            if category["id"] not in tool.get("category_ids", []):
                continue
            tools.append(
                {
                    "id": tool.get("id"),
                    "name": tool.get("name"),
                    "package": tool.get("package"),
                    "command": tool.get("command"),
                    "available": tool.get("available"),
                    "installed": tool.get("installed"),
                    "kali_categories": tool.get("categories", []),
                    "comment": tool.get("comment"),
                }
            )
        manifest = {
            "schema": "kali_win_core.tools.manifest.v1",
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "category": {
                "id": category["id"],
                "name": category["name"],
                "kali_menu_name": category.get("kali_menu_name"),
                "description": category.get("description"),
            },
            "total": len(tools),
            "available": sum(1 for tool in tools if tool["available"]),
            "installed": sum(1 for tool in tools if tool["installed"]),
            "tools": sorted(tools, key=lambda item: (str(item["name"]).lower(), str(item["package"]))),
        }
        target = folder / "tools.json"
        target.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        written.append({"id": category["id"], "total": manifest["total"], "available": manifest["available"], "installed": manifest["installed"]})
    return {"categories": len(written), "manifests": written}


def start_wsl() -> dict[str, Any]:
    if is_windows():
        result = subprocess.run(
            ["wsl.exe", "-d", DEFAULT_DISTRO, "-u", DEFAULT_USER, "--", "/bin/true"],
            text=True,
            capture_output=True,
            timeout=120,
            check=False,
        )
        if result.returncode != 0:
            raise WslError((result.stderr or result.stdout or "Could not start WSL").strip())
    invalidate_cache()
    ensure_bridge(build_if_missing=True)
    return core_status(force=True)


class CoreHandler(BaseHTTPRequestHandler):
    server_version = f"KaliWinCore/{VERSION}"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        sys.stderr.write(f"[{time.strftime('%H:%M:%S')}] {format % args}\n")

    def send_json(self, status_code: int, payload: Any) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length <= 0:
            return {}
        if length > 1024 * 1024:
            raise ValueError("Request body too large")
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        try:
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            query = parse_qs(parsed.query)
            if path == "/api/health":
                self.send_json(200, {"status": "ok", "service": SERVICE, "version": VERSION, "timestamp": time.time()})
                return
            if path == "/api/status":
                self.send_json(200, core_status(force=query.get("refresh", ["0"])[0] in ("1", "true")))
                return
            if path == "/api/sysinfo":
                self.send_json(200, wsl_sysinfo())
                return
            if path == "/api/categories":
                force = query.get("refresh", ["0"])[0] in ("1", "true")
                inventory = get_inventory(force)
                self.send_json(
                    200,
                    {
                        "service": SERVICE,
                        "total": len(load_categories()),
                        "tools_total": inventory.get("total", 0),
                        "tools_available": inventory.get("available", 0),
                        "tools_installed": inventory.get("installed", 0),
                        "categories": get_categories(force=force),
                    },
                )
                return
            if path == "/api/tools":
                category = query.get("category", [None])[0]
                search = query.get("search", [None])[0]
                available_only = query.get("available", ["0"])[0] in ("1", "true", "yes")
                force = query.get("refresh", ["0"])[0] in ("1", "true")
                payload = get_tools(category, search, available_only, force)
                payload["service"] = SERVICE
                payload["category"] = category
                self.send_json(200, payload)
                return
            if path == "/api/packages":
                self.send_json(200, bridge_call("--packages", timeout=60.0))
                return
            self.send_json(404, {"error": "not found", "path": path})
        except WslError as exc:
            self.send_json(503, {"error": str(exc), "service": SERVICE})
        except Exception as exc:  # noqa: BLE001
            self.send_json(500, {"error": str(exc), "service": SERVICE})

    def do_POST(self) -> None:  # noqa: N802
        try:
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            if path == "/api/refresh":
                invalidate_cache()
                self.send_json(200, core_status(force=True))
                return
            if path == "/api/manifests":
                self.send_json(200, write_manifests())
                return
            if path == "/api/wsl/start":
                self.send_json(200, start_wsl())
                return
            if path == "/api/run":
                payload = self.read_json()
                command = payload.get("command")
                if isinstance(command, str):
                    import shlex

                    arguments = shlex.split(command)
                elif isinstance(command, list) and all(isinstance(item, str) for item in command):
                    arguments = command
                else:
                    raise ValueError("command must be a string or list of strings")
                timeout = float(payload.get("timeout", 120.0))
                timeout = max(1.0, min(timeout, 300.0))
                self.send_json(200, run_command(arguments, timeout=timeout))
                return
            self.send_json(404, {"error": "not found", "path": path})
        except (ValueError, json.JSONDecodeError) as exc:
            self.send_json(400, {"error": str(exc), "service": SERVICE})
        except WslError as exc:
            self.send_json(503, {"error": str(exc), "service": SERVICE})
        except Exception as exc:  # noqa: BLE001
            self.send_json(500, {"error": str(exc), "service": SERVICE})


def serve(host: str, port: int) -> int:
    server = ThreadingHTTPServer((host, port), CoreHandler)
    print(f"{SERVICE} {VERSION} listening on http://{host}:{port} (WSL distro: {DEFAULT_DISTRO})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Shutting down.", flush=True)
    finally:
        server.server_close()
    return 0


def print_json(payload: Any) -> None:
    print(json.dumps(payload, indent=2, ensure_ascii=False))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command")

    serve_parser = sub.add_parser("serve", help="Run the local HTTP core service")
    serve_parser.add_argument("--host", default=DEFAULT_HOST)
    serve_parser.add_argument("--port", type=int, default=DEFAULT_PORT)

    sub.add_parser("status", help="Show WSL/Kali core status")
    sub.add_parser("sysinfo", help="Show Kali system information")

    tools_parser = sub.add_parser("tools", help="List Kali tools")
    tools_parser.add_argument("--category")
    tools_parser.add_argument("--search")
    tools_parser.add_argument("--available", action="store_true")
    tools_parser.add_argument("--json", action="store_true")

    sub.add_parser("categories", help="List the 16 Kali tool categories")
    sub.add_parser("manifests", help="Export per-category tools.json manifests under _tools")

    run_parser = sub.add_parser("run", help="Run a command inside Kali")
    run_parser.add_argument("arguments", nargs=argparse.REMAINDER)

    sub.add_parser("build-bridge", help="Compile the C++ bridge inside Kali")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    command = args.command or "status"
    try:
        if command == "serve":
            return serve(args.host, args.port)
        if command == "status":
            print_json(core_status())
            return 0
        if command == "sysinfo":
            print_json(wsl_sysinfo())
            return 0
        if command == "categories":
            print_json(get_categories())
            return 0
        if command == "manifests":
            print_json(write_manifests())
            return 0
        if command == "tools":
            payload = get_tools(category=args.category, search=args.search, available_only=args.available)
            if args.json:
                print_json(payload)
            else:
                for tool in payload["tools"]:
                    marker = "*" if tool.get("available") else " "
                    print(f"{marker} {tool['name']:<28} {','.join(tool.get('category_ids', [])):<30} {tool.get('command', '')}")
                print(f"Total: {payload['total']}  Available: {payload['available']}  Installed: {payload['installed']}")
            return 0
        if command == "run":
            arguments = list(args.arguments)
            if arguments and arguments[0] == "--":
                arguments = arguments[1:]
            print_json(run_command(arguments))
            return 0
        if command == "build-bridge":
            print(build_bridge())
            return 0
        parser.print_help()
        return 2
    except WslError as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
