#!/usr/bin/env python3
"""CLI entry point for the ARTEX-style agent loop.

Thin wrapper around ``cyber_agent._loops.artex_agent.cli:main``.

Examples:
    .venv\\Scripts\\python.exe cyber_agent\\_loops\\run_artex.py --list-subagents
    .venv\\Scripts\\python.exe cyber_agent\\_loops\\run_artex.py --demo --target http://127.0.0.1 --authorized-lab
    .venv\\Scripts\\python.exe cyber_agent\\_loops\\run_artex.py "Assess http://127.0.0.1" --authorized-lab
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cyber_agent._loops.artex_agent.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
