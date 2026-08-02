#!/usr/bin/env python3
"""
ActiveCyberOffense — Agentic Counter-Strike CLI
===============================================
Run the DeepSeek-Flash counter-strike agent interactively.

Usage:
    python -m agentic_offense                       # interactive REPL
    python -m agentic_offense "strike 1.2.3.4"      # one-shot
    python -m agentic_offense --list-targets        # show confirmed attackers
    python -m agentic_offense --status              # countermeasure status
"""

from __future__ import annotations

import sys

from . import OffenseAgent, execute_tool


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]

    if not argv:
        # Interactive REPL
        agent = OffenseAgent()
        print("⚔️ ActiveCyberOffense agent (DeepSeek Flash). Type 'quit' to exit.")
        print("   Try: 'strike 1.2.3.4' | 'list targets' | 'recon processes'")
        while True:
            try:
                line = input("\nstrike> ").strip()
            except (EOFError, KeyboardInterrupt):
                break
            if not line:
                continue
            if line.lower() in ("quit", "exit"):
                break
            if line.strip().startswith("!"):
                # raw tool call: !list_targets {"limit":5}
                parts = line.strip()[1:].split(None, 1)
                name = parts[0]
                import json as _json
                args = _json.loads(parts[1]) if len(parts) > 1 else {}
                print(execute_tool(name, args))
                continue
            print("\n" + agent.chat(line))

    elif argv[0] == "--list-targets":
        print(execute_tool("list_targets", {"limit": 20}))
    elif argv[0] == "--status":
        print(execute_tool("status", {}))
    elif argv[0].startswith("--"):
        print(f"Unknown flag: {argv[0]}")
        return 2
    else:
        agent = OffenseAgent()
        print(agent.chat(" ".join(argv)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
