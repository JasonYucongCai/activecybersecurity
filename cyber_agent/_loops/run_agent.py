#!/usr/bin/env python3
"""CLI for the Kali cybersecurity agent loop.

Examples:

    .venv\\Scripts\\python.exe cyber_agent\\_loops\\run_agent.py "Discover web services on 127.0.0.1 with nmap and nikto" --authorized-lab
    .venv\\Scripts\\python.exe cyber_agent\\_loops\\run_agent.py --list-tools --category 01_reconnaissance
    .venv\\Scripts\\python.exe cyber_agent\\_loops\\run_agent.py --show-config
    .venv\\Scripts\\python.exe cyber_agent\\_loops\\run_agent.py "..." --dry-run --max-iterations 1
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cyber_agent._loops import kali_tools  # noqa: E402
from cyber_agent._loops.agent_loop import run_agent  # noqa: E402
from cyber_agent._loops.llm_config import load_settings  # noqa: E402


def _on_event(event: str, data: dict) -> None:
    if event == "iteration":
        print(f"[iteration {data['iteration']}] model={data['model']}", flush=True)
    elif event == "tool_call":
        print(f"  -> {data['tool']}({json.dumps(data['arguments'], ensure_ascii=False)})", flush=True)
    elif event == "tool_result":
        preview = data["result"].replace("\n", " ")[:300]
        print(f"  <- {preview}", flush=True)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("task", nargs="?", help="Task for the agent")
    parser.add_argument("--max-iterations", type=int, default=12)
    parser.add_argument("--model", help="Override model id (also sets OPENAI_MODEL for this run)")
    parser.add_argument("--profile", help="Profile id from IWS_IPP_LLM_backend/.env.json")
    parser.add_argument("--env-file", help="Path to provider config JSON (default IWS_IPP_LLM_backend/.env.json)")
    parser.add_argument("--authorized-lab", action="store_true", help="Confirm targets are authorized lab/owned systems")
    parser.add_argument("--dry-run", action="store_true", help="Print the OpenAI tools and loop config without calling the API")
    parser.add_argument("--show-config", action="store_true", help="Show selected provider/model (secrets redacted)")
    parser.add_argument("--list-tools", action="store_true", help="List available Kali tools from _tools")
    parser.add_argument("--category", help="Category filter for --list-tools")
    parser.add_argument("--search", help="Search filter for --list-tools")
    parser.add_argument("--json", action="store_true", help="JSON output for --list-tools / --dry-run")
    return parser


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError):
            pass
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_tools:
        payload = kali_tools.list_tools(category=args.category, search=args.search, available_only=True)
        if args.json:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            for tool in payload["tools"]:
                print(f"{tool['name']:<30} {','.join(tool['categories']):<32} {tool['command']}")
            print(f"Total: {payload['total']} (returned {payload['returned']})")
        return 0

    if args.show_config or args.dry_run:
        try:
            settings = load_settings(args.env_file)
            if args.profile:
                import os

                os.environ["KALI_AGENT_PROFILE"] = args.profile
                settings = load_settings(args.env_file)
            if args.model:
                settings.model = args.model
        except Exception as exc:  # noqa: BLE001
            print(f"LLM config error: {exc}", file=sys.stderr)
            return 2
        summary = {
            "provider": settings.provider,
            "profile_id": settings.profile_id,
            "model": settings.model,
            "api_type": settings.api_type,
            "base_url": settings.base_url,
            "api_key_present": settings.has_api_key,
            "max_output_tokens": settings.max_output_tokens,
        }
        if args.dry_run:
            summary["tools"] = [tool["function"]["name"] for tool in kali_tools.OPENAI_TOOLS]
            summary["available_tools_total"] = kali_tools.list_tools(limit=1).get("total")
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return 0

    if not args.task:
        parser.print_help()
        return 2
    if not args.authorized_lab:
        print("Refusing to run without --authorized-lab: confirm you are authorized to test the target.", file=sys.stderr)
        return 2
    try:
        settings = load_settings(args.env_file)
        if args.profile:
            import os

            os.environ["KALI_AGENT_PROFILE"] = args.profile
            settings = load_settings(args.env_file)
        if args.model:
            settings.model = args.model
    except Exception as exc:  # noqa: BLE001
        print(f"LLM config error: {exc}", file=sys.stderr)
        return 2

    try:
        result = run_agent(args.task, settings=settings, max_iterations=args.max_iterations, on_event=_on_event)
    except Exception as exc:  # noqa: BLE001
        print(f"Agent loop error: {exc}", file=sys.stderr)
        return 1
    print("\n=== Final answer ===")
    print(result.final_answer)
    print(f"\n[iterations={result.iterations} tool_calls={len(result.tool_records)} stopped={result.stopped_reason}]")
    if args.json:
        print(json.dumps({"final_answer": result.final_answer, "iterations": result.iterations, "tool_calls": [{"name": r.name, "arguments": r.arguments} for r in result.tool_records]}, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
