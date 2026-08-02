#!/usr/bin/env python3
"""
Standard Check — Comprehensive One-Time Script
==============================================
The "One-Time" button enacts THIS script. It runs in its own process,
executes each standard tool as a separate subprocess, aggregates their
JSON, and persists to the decentralized database.

    python standard_check/run_once.py
    → prints the full results JSON to stdout

Exit code: 0 = success.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

TOOLS_DIR = Path(__file__).resolve().parent / "tools"
from standard_check.tools import TOOL_ORDER  # noqa: E402


def _run_tool(script: str, timeout: int = 90) -> dict:
    """Run one tool script as its own process; parse its JSON output."""
    path = TOOLS_DIR / script
    try:
        proc = subprocess.run(
            [sys.executable, str(path)],
            capture_output=True, text=True, timeout=timeout,
            encoding="utf-8", errors="replace",
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        out = proc.stdout.strip()
        if proc.returncode == 0 and out:
            return json.loads(out)
        return {"name": script, "error": out[:300] or proc.stderr[:300]}
    except subprocess.TimeoutExpired:
        return {"name": script, "error": f"timeout>{timeout}s"}
    except Exception as e:
        return {"name": script, "error": str(e)}


def run_once() -> dict:
    t0 = time.time()
    results = {
        "tier": "Standard Check", "tier_id": "standard",
        "started": datetime.now().isoformat(timespec="seconds"),
        "layers": [],
        "mode": "once",
    }
    flagged_total = 0
    for script in TOOL_ORDER:
        layer = _run_tool(script)
        results["layers"].append(layer)
        flagged_total += int(layer.get("flagged", 0) or 0)

    results["elapsed"] = round(time.time() - t0, 2)
    results["total_flags"] = flagged_total

    try:
        from database import save_monitor_status
        save_monitor_status("standard", "idle", {
            "elapsed": results["elapsed"], "flags": flagged_total,
            "mode": "once",
        })
    except Exception:
        pass
    return results


def main():
    try:
        r = run_once()
        # ensure stdout survives GBK/other code pages on Windows
        text = json.dumps(r, ensure_ascii=True)
        sys.stdout.buffer.write(text.encode("utf-8"))
        sys.exit(0)
    except Exception as e:
        text = json.dumps({"ok": False, "error": str(e)}, ensure_ascii=True)
        sys.stdout.buffer.write(text.encode("utf-8"))
        sys.exit(1)


if __name__ == "__main__":
    main()
