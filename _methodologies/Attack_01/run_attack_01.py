#!/usr/bin/env python3
"""Standard server/website attack runner (`Attack_01`).

Executes the bounded standard attack methodology described in
`attack_01_standard.md` using the installed Kali tools through the in-process
`kali_win_core` layer (no HTTP server).

Authorized lab / owned systems only. Use `--dry-run` to preview commands
without executing them.

Examples:
    .venv\\Scripts\\python.exe _methodologies\\Attack_01\\run_attack_01.py --target http://127.0.0.1 --dry-run
    .venv\\Scripts\\python.exe _methodologies\\Attack_01\\run_attack_01.py --target http://127.0.0.1 --authorized-lab
    .venv\\Scripts\\python.exe _methodologies\\Attack_01\\run_attack_01.py --target http://127.0.0.1 --authorized-lab --sqli-url "http://127.0.0.1/item?id=1"
"""

from __future__ import annotations

import argparse
import json
import shlex
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cyber_agent._loops import kali_tools  # noqa: E402

DEFAULT_WORDLIST = "/usr/share/wordlists/dirb/common.txt"
MAX_PREVIEW_CHARS = 4000


@dataclass
class CommandSpec:
    kind: str  # "tool" or "shell"
    name: str
    arguments: str
    timeout: float

    def preview(self) -> str:
        if self.kind == "tool":
            return f"{self.name} {self.arguments}".strip()
        return self.arguments


@dataclass
class Step:
    id: str
    title: str
    description: str
    commands: list[CommandSpec]


def _tool(name: str, arguments: str, timeout: float) -> CommandSpec:
    return CommandSpec("tool", name, arguments, timeout)


def _shell(command: str, timeout: float) -> CommandSpec:
    return CommandSpec("shell", "", command, timeout)


def _split_target(target: str, explicit_url: str | None) -> tuple[str, str]:
    value = target.strip()
    if value.startswith(("http://", "https://")):
        parsed = urlparse(value)
        host = parsed.hostname or value
        url = explicit_url or value
    else:
        host = value.split("/", 1)[0]
        url = explicit_url or f"http://{host}"
    return host, url.rstrip("/")


def _http_status_check(url: str, path: str, timeout: float = 15.0) -> CommandSpec:
    label = path.lstrip("/")
    target = f"{url.rstrip('/')}/{label}"
    command = (
        "curl -sS -o /dev/null -w "
        + shlex.quote(label + " %{http_code}\\n")
        + " --max-time 10 "
        + shlex.quote(target)
    )
    return _shell(command, timeout)


def build_steps(args: argparse.Namespace) -> list[Step]:
    host, url = _split_target(args.target, args.url)
    timeout = float(args.timeout)
    wordlist = args.wordlist
    qhost = shlex.quote(host)
    qurl = shlex.quote(url)
    steps: list[Step] = []

    steps.append(
        Step(
            "fingerprint",
            "Baseline server and web fingerprint",
            "Identify open web ports, web stack, WAF, and HTTP headers.",
            [
                _tool("nmap", f"-Pn -sV -T4 -p 80,443,8080,8443 {qhost}", max(timeout, 120.0)),
                _tool("whatweb", f"-a 3 {qurl}", timeout),
                _tool("wafw00f", qurl, timeout),
                _shell(f"curl -sS -I --max-time 15 {qurl} | head -40", 30.0),
            ],
        )
    )
    steps.append(
        Step(
            "content_discovery",
            "Content discovery and exposed files",
            "Bounded directory brute force plus checks for common exposed artifacts.",
            [
                _tool(
                    "feroxbuster",
                    f"-u {shlex.quote(url + '/')} -w {shlex.quote(wordlist)} -t 10 -d 2 --time-limit 90s",
                    max(timeout, 120.0),
                ),
                _http_status_check(url, "robots.txt"),
                _http_status_check(url, "sitemap.xml"),
                _http_status_check(url, ".git/HEAD"),
                _http_status_check(url, ".env"),
            ],
        )
    )
    steps.append(
        Step(
            "web_vuln_scan",
            "Automated web vulnerability scanning",
            "Run bounded Nikto and Nuclei scans; findings are leads for validation.",
            [
                _tool("nikto", f"-h {qurl} -maxtime 90 -nointeractive", max(timeout, 120.0)),
                _tool(
                    "nuclei",
                    f"-u {qurl} -severity info,low,medium -rate-limit 40 -timeout 10 -silent",
                    max(timeout, 180.0),
                ),
            ],
        )
    )
    steps.append(
        Step(
            "param_discovery",
            "HTTP parameter discovery",
            "Discover hidden HTTP parameters with Arjun.",
            [_tool("arjun", f"-u {qurl}", max(timeout, 120.0))],
        )
    )

    if args.cms == "wordpress":
        steps.append(
            Step(
                "cms_vuln_scan",
                "WordPress enumeration",
                "Enumerate WordPress version, plugins, themes, and users with WPScan.",
                [
                    _tool(
                        "wpscan",
                        f"--url {qurl} --enumerate vp,vt,u --random-user-agent",
                        max(timeout, 180.0),
                    )
                ],
            )
        )
    if args.sqli_url:
        steps.append(
            Step(
                "sqli_check",
                "SQL injection validation",
                "Validate SQL injection on the explicitly supplied URL with bounded sqlmap options.",
                [
                    _tool(
                        "sqlmap",
                        f"-u {shlex.quote(args.sqli_url)} --batch --level=2 --risk=1 --smart "
                        "--timeout 10 --retries 1 --output-dir /tmp/sqlmap-out",
                        max(timeout, 180.0),
                    )
                ],
            )
        )
    if args.xss_url:
        steps.append(
            Step(
                "xss_check",
                "Cross-site scripting validation",
                "Validate reflected XSS on the explicitly supplied URL with Dalfox.",
                [
                    _tool(
                        "dalfox",
                        f"url {shlex.quote(args.xss_url)} --no-spinner --silence",
                        max(timeout, 120.0),
                    )
                ],
            )
        )
    if args.cmd_url:
        steps.append(
            Step(
                "command_injection_check",
                "Command injection validation",
                "Validate command injection on the explicitly supplied URL with Commix.",
                [
                    _tool(
                        "commix",
                        f"--url={shlex.quote(args.cmd_url)} --batch --level=2 --risk=1 --timeout=10",
                        max(timeout, 120.0),
                    )
                ],
            )
        )
    if args.searchsploit:
        steps.append(
            Step(
                "known_exploits",
                "Public exploit lookup",
                "Search Exploit-DB for the supplied product/version query.",
                [_tool("searchsploit", shlex.quote(args.searchsploit), timeout)],
            )
        )
    return steps


def _execute_command(spec: CommandSpec) -> dict[str, Any]:
    started = time.time()
    try:
        if spec.kind == "tool":
            payload = kali_tools.run_tool(spec.name, spec.arguments, timeout=spec.timeout)
        else:
            payload = kali_tools.run_shell(spec.arguments, timeout=spec.timeout)
    except Exception as exc:  # noqa: BLE001
        return {
            "kind": spec.kind,
            "command": spec.preview(),
            "error": str(exc),
            "elapsed_seconds": round(time.time() - started, 2),
        }
    return {
        "kind": spec.kind,
        "command": spec.preview(),
        "elapsed_seconds": round(time.time() - started, 2),
        **payload,
    }


def _tail(text: str, limit: int = MAX_PREVIEW_CHARS) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n... [truncated {len(text) - limit} chars]"


def _print_console(report: dict[str, Any]) -> None:
    print(f"Target: {report['target']}  URL: {report['url']}")
    for step in report["steps"]:
        print(f"\n=== [{step['id']}] {step['title']} ===")
        for result in step["results"]:
            print(f"$ {result['command']}")
            if result.get("error"):
                print(f"[error] {result['error']}")
                continue
            stdout = _tail(str(result.get("stdout") or ""))
            stderr = _tail(str(result.get("stderr") or ""))
            if stdout.strip():
                print(stdout.rstrip())
            if stderr.strip():
                print("[stderr]\n" + stderr.rstrip())
            print(f"[exit {result.get('exit_code')}]")
    print(f"\n[steps={len(report['steps'])} elapsed={report['elapsed_seconds']}s]")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--target", required=True, help="Target IP, hostname, or URL")
    parser.add_argument("--url", help="Override the web URL (default derived from --target)")
    parser.add_argument("--wordlist", default=DEFAULT_WORDLIST, help="Web content wordlist inside Kali")
    parser.add_argument("--cms", choices=["wordpress"], help="Enable CMS-specific checks")
    parser.add_argument("--sqli-url", help="Explicit URL with a parameter to validate SQL injection")
    parser.add_argument("--xss-url", help="Explicit URL with a parameter to validate reflected XSS")
    parser.add_argument("--cmd-url", help="Explicit URL with a parameter to validate command injection")
    parser.add_argument("--searchsploit", help="Product/version query for searchsploit")
    parser.add_argument("--timeout", type=float, default=120.0, help="Per-command timeout in seconds (1-300)")
    parser.add_argument("--step", action="append", dest="steps", help="Run only this step id (repeatable)")
    parser.add_argument("--list-steps", action="store_true", help="List available step ids and exit")
    parser.add_argument("--dry-run", action="store_true", help="Print the commands without executing them")
    parser.add_argument("--authorized-lab", action="store_true", help="Confirm the target is an authorized lab/owned system")
    parser.add_argument("--json", action="store_true", help="Print the JSON report to stdout")
    parser.add_argument("--output", help="Write the JSON report to a new local file")
    return parser


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError):
            pass
    parser = build_parser()
    args = parser.parse_args(argv)
    steps = build_steps(args)

    if args.list_steps:
        print(json.dumps([{"id": step.id, "title": step.title, "description": step.description} for step in steps], indent=2))
        return 0

    selected = set(args.steps or [])
    if selected:
        known = {step.id for step in steps}
        unknown = selected - known
        if unknown:
            print(f"Unknown step id(s): {', '.join(sorted(unknown))}. Known: {', '.join(sorted(known))}", file=sys.stderr)
            return 2
        steps = [step for step in steps if step.id in selected]

    host, url = _split_target(args.target, args.url)
    if args.dry_run:
        payload = {
            "dry_run": True,
            "methodology": "attack_01",
            "target": host,
            "url": url,
            "steps": [
                {
                    "id": step.id,
                    "title": step.title,
                    "description": step.description,
                    "commands": [command.preview() for command in step.commands],
                }
                for step in steps
            ],
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0

    if not args.authorized_lab:
        print("Refusing to run without --authorized-lab: confirm the target is authorized.", file=sys.stderr)
        return 2

    started = time.time()
    report: dict[str, Any] = {
        "methodology": "attack_01",
        "target": host,
        "url": url,
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "steps": [],
    }
    for step in steps:
        print(f"[*] {step.id}: {step.title}", file=sys.stderr)
        report["steps"].append(
            {
                "id": step.id,
                "title": step.title,
                "description": step.description,
                "results": [_execute_command(command) for command in step.commands],
            }
        )
    report["elapsed_seconds"] = round(time.time() - started, 2)

    if args.output:
        target = Path(args.output)
        if target.exists():
            print(f"Refusing to overwrite existing file: {target}", file=sys.stderr)
            return 2
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        _print_console(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
