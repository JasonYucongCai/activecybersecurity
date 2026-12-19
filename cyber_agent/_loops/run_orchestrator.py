#!/usr/bin/env python3
"""CLI for the methodology orchestrator agentic loop.

Supervisor mode (default): an LLM orchestrator decides which methodology
sub-agents to call via function tools (`call_reconnaissance_agent`,
`call_attack_01_agent`, `call_attack_02_agent`).

Auto Attack 01 mode (`--auto-attack-01`): automatically runs the
reconnaissance agent, then the Attack_01 agent, then (unless `--no-attack-02`)
the Attack_02 agent, passing accumulated findings between phases.

Examples:

    .venv\\Scripts\\python.exe cyber_agent\\_loops\\run_orchestrator.py --list-methodologies
    .venv\\Scripts\\python.exe cyber_agent\\_loops\\run_orchestrator.py "Assess http://127.0.0.1" --authorized-lab --auto-attack-01
    .venv\\Scripts\\python.exe cyber_agent\\_loops\\run_orchestrator.py --target 127.0.0.1 --auto-attack-01 --dry-run
    .venv\\Scripts\\python.exe cyber_agent\\_loops\\run_orchestrator.py "Run the standard Attack 01 workflow on http://127.0.0.1" --authorized-lab
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cyber_agent._loops import methodology_agents  # noqa: E402
from cyber_agent._loops.llm_config import load_settings  # noqa: E402
from cyber_agent._loops.orchestrator_loop import (  # noqa: E402
    ORCHESTRATOR_TOOLS,
    auto_execute_attack_01,
    run_orchestrator,
)


def _on_event(event: str, data: dict) -> None:
    agent = data.get("agent")
    prefix = f"[{agent}] " if agent else "[orchestrator] "
    if event == "subagent_start":
        print(f"{prefix}-> subagent start: {data.get('task', '')[:160]}", flush=True)
    elif event == "subagent_finish":
        print(
            f"{prefix}<- subagent finish: iterations={data.get('iterations')} "
            f"stopped={data.get('stopped_reason')} tool_calls={data.get('tool_calls')}",
            flush=True,
        )
    elif event == "subagent_error":
        print(f"{prefix}subagent error: {data.get('error')}", flush=True)
    elif event == "iteration":
        print(f"{prefix}[iteration {data.get('iteration')}] model={data.get('model')}", flush=True)
    elif event == "tool_call":
        print(f"{prefix}  -> {data.get('tool')}({json.dumps(data.get('arguments', {}), ensure_ascii=False)})", flush=True)
    elif event == "tool_result":
        preview = str(data.get("result", "")).replace("\n", " ")[:300]
        print(f"{prefix}  <- {preview}", flush=True)


def _resolve_settings(args: argparse.Namespace):
    if args.profile:
        os.environ["KALI_AGENT_PROFILE"] = args.profile
    settings = load_settings(args.env_file)
    if args.model:
        settings.model = args.model
    return settings


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("task", nargs="?", help="Task for the orchestrator / auto Attack 01 workflow")
    parser.add_argument("--target", help="Authorized lab target (IP, hostname, or URL) used when task is omitted or in auto mode")
    parser.add_argument("--auto-attack-01", action="store_true", help="Automatically run recon -> Attack_01 -> Attack_02 sub-agents")
    parser.add_argument("--no-attack-02", action="store_true", help="In auto Attack_01 mode, skip the Attack_02 phase")
    parser.add_argument("--authorized-lab", action="store_true", help="Confirm targets are authorized lab/owned systems")
    parser.add_argument("--max-iterations", type=int, default=10, help="Supervisor loop max iterations (default 10)")
    parser.add_argument("--subagent-iterations", type=int, default=8, help="Max iterations per sub-agent (default 8)")
    parser.add_argument("--model", help="Override model id for this run")
    parser.add_argument("--profile", help="Profile id from IWS_IPP_LLM_backend/.env.json")
    parser.add_argument("--env-file", help="Path to provider config JSON (default IWS_IPP_LLM_backend/.env.json)")
    parser.add_argument("--list-methodologies", action="store_true", help="List the methodology agents and documents")
    parser.add_argument("--show-config", action="store_true", help="Show selected provider/model and orchestrator tools")
    parser.add_argument("--dry-run", action="store_true", help="Print the resolved mode/config without calling the API")
    parser.add_argument("--json", action="store_true", help="Print the orchestration result as JSON")
    return parser


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError):
            pass
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_methodologies:
        print(json.dumps(methodology_agents.list_agents(), indent=2, ensure_ascii=False))
        return 0

    try:
        settings = _resolve_settings(args)
    except Exception as exc:  # noqa: BLE001
        print(f"LLM config error: {exc}", file=sys.stderr)
        return 2

    mode = "auto_attack_01" if args.auto_attack_01 else "supervisor"
    if args.auto_attack_01:
        target = (args.target or args.task or "").strip()
        if not target:
            print("--auto-attack-01 requires --target (or a positional target/task).", file=sys.stderr)
            return 2
    else:
        task = (args.task or "").strip()
        if not task and args.target:
            task = (
                f"Assess the authorized lab target {args.target}. "
                "Coordinate the reconnaissance, Attack_01, and Attack_02 methodology agents as appropriate."
            )
        if not task:
            parser.print_help()
            return 2
        target = args.target or ""

    if args.show_config or args.dry_run:
        summary = {
            "mode": mode,
            "provider": settings.provider,
            "profile_id": settings.profile_id,
            "model": settings.model,
            "api_type": settings.api_type,
            "base_url": settings.base_url,
            "api_key_present": settings.has_api_key,
            "target": target,
            "subagent_iterations": args.subagent_iterations,
            "orchestrator_tools": [tool["function"]["name"] for tool in ORCHESTRATOR_TOOLS],
            "methodology_agents": list(methodology_agents.METHODOLOGY_AGENTS),
        }
        if args.auto_attack_01:
            summary["auto_phases"] = ["reconnaissance", "attack_01"] + (
                [] if args.no_attack_02 else ["attack_02"]
            )
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return 0

    if not args.authorized_lab:
        print("Refusing to run without --authorized-lab: confirm you are authorized to test the target.", file=sys.stderr)
        return 2

    try:
        if args.auto_attack_01:
            result = auto_execute_attack_01(
                target,
                settings=settings,
                include_attack_02=not args.no_attack_02,
                recon_max_iterations=args.subagent_iterations,
                attack_01_max_iterations=args.subagent_iterations,
                attack_02_max_iterations=args.subagent_iterations,
                on_event=_on_event,
            )
        else:
            result = run_orchestrator(
                task,
                settings=settings,
                max_iterations=args.max_iterations,
                subagent_max_iterations=args.subagent_iterations,
                on_event=_on_event,
            )
    except Exception as exc:  # noqa: BLE001
        print(f"Orchestrator error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
        return 0

    print("\n=== Orchestration result ===")
    print(result.final_answer)
    print(
        f"\n[mode={result.mode} phases={len(result.invocations)} "
        f"model={result.model} stopped={result.stopped_reason}]"
    )
    for invocation in result.invocations:
        print(
            f"  - {invocation.agent}: iterations={invocation.iterations} "
            f"tool_calls={len(invocation.tool_calls)} stopped={invocation.stopped_reason} "
            f"elapsed={invocation.elapsed_seconds}s"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
