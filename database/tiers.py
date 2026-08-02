"""
database.tiers — Tier Operation Facade
======================================
Aggregates the three tier entry points. The checks live in their own
top-level packages; this module is the single import surface for
operating tiers against the database (the old top-level `tiers/`
package was flattened away).

    standard_check/  — Tier 1 package (tools + run_once + monitor)
    agentic_check/   — Tier 2 package (runner.py = 7-layer + LLM review)
    advanced_check/  — Tier 3 package (modules + tools + run_once + monitor)

Usage:
    from database.tiers import standard_once, agentic_once, advanced_once
"""

from __future__ import annotations

from standard_check import (
    run_once as standard_once,
    start_monitoring as standard_monitor,
    stop_monitoring as standard_stop,
)
from agentic_check.runner import (
    run_once as agentic_once,
    start_monitoring as agentic_monitor,
    stop_monitoring as agentic_stop,
)
from advanced_check import (
    run_once as advanced_once,
    start_monitoring as advanced_monitor,
    stop_monitoring as advanced_stop,
)
from . import load_env, get_monitor_status

__all__ = [
    "standard_once", "standard_monitor", "standard_stop",
    "agentic_once", "agentic_monitor", "agentic_stop",
    "advanced_once", "advanced_monitor", "advanced_stop",
    "load_env", "get_monitor_status",
]
