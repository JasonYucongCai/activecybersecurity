#!/usr/bin/env python3
"""Standard reconnaissance runner (`reconnaissance_01`).

Executes the bounded reconnaissance methodology described in
`reconnaissance_standard.md` using the installed Kali tools through the
in-process `kali_win_core` layer (no HTTP server).

Authorized lab / owned systems only. Use `--dry-run` to preview commands
without executing them.

Examples:
    .venv\\Scripts\\python.exe _methodologies\\reconnaissance_01\\run_recon.py --target 127.0.0.1 --dry-run
    .venv\\Scripts\\python.exe _methodologies\\reconnaissance_01\\run_recon.py --target http://127.0.0.1 --authorized-lab
    .venv\\Scripts\\python.exe _methodologies\\reconnaissance_01\\run_recon.py --target 127.0.0.1 --authorized-lab --step host_discovery --step port_service_scan
"""

from __future__ import annotations

import argparse
import ipaddress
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


def _is_ip_or_local(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return host.lower() in {"localhost"}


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


def build_steps(args: argparse.Namespace) -> list[Step]:
    host, url = _split_target(args.target, args.url)
    domain = args.domain or (None if _is_ip_or_local(host) else host)
    timeout = float(args.timeout)
    wordlist = args.wordlist
    steps: list[Step] = []

    if domain:
        qdomain = shlex.quote(domain)
        steps.append(
            Step(
                "dns_records",
                "DNS records and zone information",
                "Resolve A/NS/MX records and run passive DNS enumeration.",
                [
                    _tool("dnsrecon", f"-d {qdomain} -t std", timeout),
                    _tool("dnsenum", qdomain, timeout),
                    _shell(f"dig +short A {qdomain}; dig +short NS {qdomain}; dig +short MX {qdomain}", 30.0),
                ],
            )
        )
        steps.append(
            Step(
                "subdomains",
                "Passive subdomain enumeration",
                "Enumerate subdomains with passive OSINT tools from the _tools inventory.",
                [
                    _tool("subfinder", f"-d {qdomain} -silent", timeout),
                    _tool("assetfinder", f"--subs-only {qdomain}", timeout),
                    _tool("amass", f"enum -passive -d {qdomain} -timeout 3", max(timeout, 180.0)),
                    _tool("theHarvester", f"-d {qdomain} -b bing -l 100", max(timeout, 180.0)),
                ],
            )
        )
        steps.append(
            Step(
                "whois",
                "WHOIS registration details",
                "Read registration data for the target domain.",
                [_shell(f"whois {qdomain} | head -60", 45.0)],
            )
        )

    qhost = shlex.quote(host)
    qurl = shlex.quote(url)
    steps.append(
        Step(
            "host_discovery",
            "Host discovery",
            "Confirm the target host responds to ICMP/ARP discovery.",
            [_tool("nmap", f"-sn {qhost}", timeout)],
        )
    )
    steps.append(
        Step(
            "port_service_scan",
            "Top-port service scan",
            "Bounded TCP top-port scan with service/version detection.",
            [_tool("nmap", f"-Pn -sV -T4 --top-ports 200 {qhost}", max(timeout, 120.0))],
        )
    )
    steps.append(
        Step(
            "web_fingerprint",
            "Web stack fingerprint",
            "Identify web server, framework, WAF, and HTTP headers.",
            [
                _tool("whatweb", f"-a 3 {qurl}", timeout),
                _tool("wafw00f", qurl, timeout),
                _shell(f"curl -sS -I --max-time 15 {qurl} | head -40", 30.0),
            ],
        )
    )
    if args.tls or url.startswith("https://"):
        steps.append(
            Step(
                "tls_scan",
                "TLS configuration scan",
                "Inspect TLS protocols, ciphers, and certificate details on port 443.",
                [_tool("sslscan", shlex.quote(f"{host}:443"), timeout)],
            )
        )
    steps.append(
        Step(
            "web_content_discovery",
            "Web content discovery",
            "Bounded directory/file discovery against the target web root.",
            [
                _tool(
                    "feroxbuster",
                    f"-u {shlex.quote(url + '/')} -w {shlex.quote(wordlist)} -t 10 -d 2 --time-limit 90s",
                    max(timeout, 120.0),
                )
            ],
        )
    )
    steps.append(
        Step(
            "web_param_discovery",
            "HTTP parameter discovery",
            "Discover hidden HTTP parameters with Arjun.",
            [_tool("arjun", f"-u {qurl}", max(timeout, 120.0))],
        )
    )
    steps.append(
        Step(
            "web_vuln_scan",
            "Low-noise web vulnerability scan",
            "Run bounded Nikto and Nuclei scans; findings are leads, not verdicts.",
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
    parser.add_argument("--domain", help="Override the domain used for DNS enumeration")
    parser.add_argument("--wordlist", default=DEFAULT_WORDLIST, help="Web content wordlist inside Kali")
    parser.add_argument("--tls", action="store_true", help="Include TLS scan even for http:// URLs")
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
            "methodology": "reconnaissance_01",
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
        "methodology": "reconnaissance_01",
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
