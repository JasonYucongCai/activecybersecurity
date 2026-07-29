"""
ActiveCyberDefense — Tiers Module
=================================
Three-tier cybersecurity analysis with dual-mode operation:

  tier.standard_check   — 5-layer hygiene (once + continuous)
  tier.agentic_check    — 7-layer deep audit (once + continuous)
  tier.advanced_check   — 8 forensic modules (once + continuous)

Each tier exposes:
  run_once()          → returns full results dict
  start_monitoring(n) → background thread, updates monitor_status.json every n seconds
  stop_monitoring()   → marks tier as idle

Shared state (monitor_status.json) is read by the web UI for live updates.
"""

from tiers.standard_check import run_once as standard_once, start_monitoring as standard_monitor, stop_monitoring as standard_stop
from tiers.agentic_check import run_once as agentic_once, start_monitoring as agentic_monitor, stop_monitoring as agentic_stop
from tiers.advanced_check import run_once as advanced_once, start_monitoring as advanced_monitor, stop_monitoring as advanced_stop
from tiers.database import load_env, get_monitor_status

__all__ = [
    "standard_once", "standard_monitor", "standard_stop",
    "agentic_once", "agentic_monitor", "agentic_stop",
    "advanced_once", "advanced_monitor", "advanced_stop",
    "load_env", "get_monitor_status",
]
