#!/usr/bin/env python3
"""CLI for the ARTEX-style autonomous penetration-testing agent loop.

Examples:
    .venv\\Scripts\\python.exe cyber_agent\\_loops\\run_artex.py --list-subagents
    .venv\\Scripts\\python.exe cyber_agent\\_loops\\run_artex.py --demo --target http://127.0.0.1 --authorized-lab
    .venv\\Scripts\\python.exe cyber_agent\\_loops\\run_artex.py "Assess the web app on http://127.0.0.1" --target http://127.0.0.1 --authorized-lab
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cyber_agent._loops import kali_tools  # noqa: E402
from cyber_agent._loops.artex_agent import engine as artex_engine  # noqa: E402
from cyber_agent._loops.artex_agent import subagents as artex_subagents  # noqa: E402
from cyber_agent._loops.artex_agent import tools as artex_tools  # noqa: E402
from cyber_agent._loops.llm_config import load_settings  # noqa: E402


def _on_event(event: str, data: dict) -> None:
    role = data.get("role")
    agent = data.get("agent_id") or data.get("worker_id")
    prefix = ""
    if role:
        prefix = f"[{role}{':' + str(agent) if agent else ''}] "
    if event == "engine_start":
        print(
            f"[engine] start task={data.get('task_id')} target={data.get('target')} "
            f"mode={'LLM' if data.get('use_llm') else 'demo'} model={data.get('model') or '-'}",
            flush=True,
        )
    elif event == "round_start":
        print(f"[engine] round {data.get('round')} (graph version {data.get('version')})", flush=True)
    elif event == "planner_start":
        print(f"[planner] wake-up round {data.get('round')} ({data.get('mode')})", flush=True)
    elif event == "planner_finish":
        print(
            f"[planner] finish mode={data.get('mode')} actions={data.get('actions', [])} "
            f"summary={str(data.get('summary', ''))[:240]}",
            flush=True,
        )
    elif event == "planner_error":
        print(f"[planner] error: {data.get('error')}", file=sys.stderr, flush=True)
    elif event == "llm_fallback":
        print(f"[engine] LLM fallback ({data.get('component')}): {data.get('reason')}", file=sys.stderr, flush=True)
    elif event == "todo_step_dispatched":
        print(f"[engine] todolist step {data.get('step_id')} dispatched as {data.get('intent_id')}: {data.get('title')}", flush=True)
    elif event == "worker_start":
        print(f"[worker:{data.get('worker_id')}] start {data.get('intent_id')} phase={data.get('phase')} — {data.get('title')}", flush=True)
    elif event == "worker_finish":
        print(
            f"[worker:{data.get('worker_id')}] finish {data.get('intent_id')} status={data.get('status')} "
            f"summary={str(data.get('summary', ''))[:240]}",
            flush=True,
        )
    elif event in ("worker_error", "subagent_error", "engine_error"):
        print(f"{prefix}{event}: {data.get('error')}", file=sys.stderr, flush=True)
    elif event == "subagent_start":
        print(f"[subagent:{data.get('agent_id')}] start on {data.get('node_id')} ({data.get('source')})", flush=True)
    elif event == "subagent_finish":
        print(
            f"[subagent:{data.get('agent_id')}] finish on {data.get('node_id')} status={data.get('status')} "
            f"summary={str(data.get('summary', ''))[:240]}",
            flush=True,
        )
    elif event == "tool_call":
        print(f"{prefix}  -> {data.get('tool')}({json.dumps(data.get('arguments', {}), ensure_ascii=False)[:300]})", flush=True)
    elif event == "engine_stalled":
        print(f"[engine] stalled at round {data.get('round')}: {data.get('reason')}", flush=True)
    elif event == "engine_finish":
        print(f"[engine] finish status={data.get('status')} rounds={data.get('rounds')} stats={data.get('stats')}", flush=True)
    elif event == "goal_proven":
        print(f"[engine] goal proven: {data.get('goal_id')} (all_proven={data.get('all_goals_proven')})", flush=True)


def _resolve_settings(args: argparse.Namespace):
    if args.profile:
        os.environ["KALI_AGENT_PROFILE"] = args.profile
    settings = load_settings(args.env_file)
    if args.model:
        settings.model = args.model
    return settings


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("task", nargs="?", help="Task description for the ARTEX engine")
    parser.add_argument("--target", help="Authorized lab target (IP, hostname, or URL)")
    parser.add_argument("--authorized-lab", action="store_true", help="Confirm targets are authorized lab/owned systems")
    parser.add_argument("--demo", action="store_true", help="Run the deterministic offline demo (no LLM calls)")
    parser.add_argument("--demo-live-tools", action="store_true", help="With --demo, also try a bounded live Kali tool call")
    parser.add_argument("--max-rounds", type=int, default=8, help="Maximum engine rounds (default 8)")
    parser.add_argument("--max-workers", type=int, default=2, help="Concurrent workers per round (default 2)")
    parser.add_argument("--max-iterations", type=int, default=8, help="Max LLM iterations per planner/worker/subagent loop")
    parser.add_argument("--max-subagents", type=int, default=6, help="Maximum automatic subagent runs (default 6)")
    parser.add_argument("--no-subagents", action="store_true", help="Disable node-scoped subagents")
    parser.add_argument("--no-fallback", action="store_true", help="Do not fall back to heuristic planner/worker/subagent on LLM error")
    parser.add_argument("--no-persist", action="store_true", help="Do not persist the graph JSON under runtime/artex/tasks")
    parser.add_argument("--model", help="Override model id for this run")
    parser.add_argument("--profile", help="Profile id from IWS_IPP_LLM_backend/.env.json")
    parser.add_argument("--env-file", help="Path to provider config JSON (default IWS_IPP_LLM_backend/.env.json)")
    parser.add_argument("--list-subagents", action="store_true", help="List the node-scoped subagents")
    parser.add_argument("--list-tools", action="store_true", help="List available Kali tools from _tools")
    parser.add_argument("--category", help="Category filter for --list-tools")
    parser.add_argument("--search", help="Search filter for --list-tools")
    parser.add_argument("--show-config", action="store_true", help="Show selected provider/model and loop config (secrets redacted)")
    parser.add_argument("--dry-run", action="store_true", help="Print the resolved config and exit without running")
    parser.add_argument("--json", action="store_true", help="Print the engine result as JSON")
    parser.add_argument("--include-graph", action="store_true", help="Include the full graph JSON in --json output")
    parser.add_argument("--output", help="Also save the final graph JSON to this path")
    return parser


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError):
            pass
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_subagents:
        print(json.dumps(artex_subagents.list_subagents(), indent=2, ensure_ascii=False))
        return 0

    if args.list_tools:
        payload = kali_tools.list_tools(category=args.category, search=args.search, available_only=True)
        if args.json:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            for tool in payload["tools"]:
                print(f"{tool['name']:<30} {','.join(tool['categories']):<32} {tool['command']}")
            print(f"Total: {payload['total']} (returned {payload['returned']})")
        return 0

    target = (args.target or "").strip()
    if not target and args.task:
        import re

        match = re.search(r"https?://[^\s,;]+", args.task)
        target = match.group(0) if match else ""
    task = (args.task or "").strip() or (f"Assess the authorized lab target {target}" if target else "")
    if not target:
        target = "127.0.0.1"

    settings = None
    if not args.demo:
        try:
            settings = _resolve_settings(args)
        except Exception as exc:  # noqa: BLE001
            print(f"LLM config error: {exc}", file=sys.stderr)
            return 2

    if args.show_config or args.dry_run:
        summary = {
            "mode": "demo" if args.demo else "llm",
            "task": task,
            "target": target,
            "provider": "offline" if args.demo else settings.provider,
            "profile_id": "offline" if args.demo else settings.profile_id,
            "model": "heuristic" if args.demo else settings.model,
            "api_type": "none" if args.demo else settings.api_type,
            "api_key_present": False if args.demo else settings.has_api_key,
            "max_rounds": args.max_rounds,
            "max_workers": args.max_workers,
            "max_iterations": args.max_iterations,
            "subagents_enabled": not args.no_subagents,
            "max_subagents": args.max_subagents,
            "fallback_heuristic": not args.no_fallback,
            "planner_tools": artex_tools.PLANNER_TOOL_NAMES,
            "worker_tools": artex_tools.WORKER_TOOL_NAMES,
            "subagents": list(artex_subagents.SUBAGENTS),
            "persist": not args.no_persist,
            "demo_live_tools": bool(args.demo_live_tools),
        }
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return 0

    if not args.authorized_lab:
        print("Refusing to run without --authorized-lab: confirm you are authorized to test the target.", file=sys.stderr)
        return 2

    try:
        if args.demo:
            result = artex_engine.run_demo(
                task,
                target,
                max_rounds=args.max_rounds,
                max_workers=args.max_workers,
                enable_subagents=not args.no_subagents,
                max_subagents=args.max_subagents,
                demo_run_kali=args.demo_live_tools,
                persist=not args.no_persist,
                on_event=_on_event,
            )
        else:
            engine = artex_engine.ArtexEngine(
                task,
                target,
                settings=settings,
                use_llm=True,
                max_rounds=args.max_rounds,
                max_workers=args.max_workers,
                max_planner_iterations=args.max_iterations,
                max_worker_iterations=args.max_iterations,
                max_subagent_iterations=args.max_iterations,
                enable_subagents=not args.no_subagents,
                max_subagents=args.max_subagents,
                fallback_heuristic=not args.no_fallback,
                persist=not args.no_persist,
                on_event=_on_event,
            )
            result = engine.run()
    except Exception as exc:  # noqa: BLE001
        print(f"ARTEX engine error: {exc}", file=sys.stderr)
        return 1

    if args.output and result.graph is not None:
        saved = result.graph.save(args.output)
        print(f"\nGraph also saved to: {saved}")

    print("\n=== ARTEX final summary ===")
    print(result.final_answer)
    print(
        f"\n[status={result.status} rounds={result.rounds} events={result.events} "
        f"elapsed={result.elapsed_seconds}s]"
    )
    if args.json:
        print(json.dumps(result.to_dict(include_graph=args.include_graph), indent=2, ensure_ascii=False))
    return 0 if result.status in ("done", "max_rounds") else 1


if __name__ == "__main__":
    sys.exit(main())
