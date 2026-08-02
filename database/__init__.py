"""
database — Decentralized Database (combined package)
====================================================
The database runs as its OWN process — SQLite behind HTTP JSON-RPC on
127.0.0.1:8767, with WAL-mode concurrent reads and serialized writes.

This package owns BOTH the code (server/client/schema/patterns) and the
data (findings.db, findings.json, history/).

Usage:
    python -m database.server            # run the server process
    from database import upsert_finding, get_findings, get_stats
"""

from .client import (
    upsert_finding, get_findings, get_findings_by_tier, get_unreviewed,
    clear_all, update_system_state, get_system_state, get_stats,
    get_full_state, save_monitor_status, get_monitor_status,
    ensure_server, shutdown_server, rpc,
)
from .patterns import (
    load_env, ip_scope,
    SUSPICIOUS_NAMES, SUSPICIOUS_CMDS, TEMP_MARKERS,
    SENSITIVE_PORTS, COMMON_PORTS,
    PROJECT_ROOT, AGENTIC_ENV,
)
# path constants (legacy importers: run_ui, db_bridge, ...)
from .client import STATUS_FILE, DB_DIR, DB_FILE, HOST, PORT

__all__ = [
    "upsert_finding", "get_findings", "get_findings_by_tier", "get_unreviewed",
    "clear_all", "update_system_state", "get_system_state", "get_stats",
    "get_full_state", "save_monitor_status", "get_monitor_status",
    "ensure_server", "shutdown_server", "rpc",
    "load_env", "ip_scope",
    "SUSPICIOUS_NAMES", "SUSPICIOUS_CMDS", "TEMP_MARKERS",
    "SENSITIVE_PORTS", "COMMON_PORTS",
    "PROJECT_ROOT", "AGENTIC_ENV",
    "STATUS_FILE", "DB_DIR", "DB_FILE", "HOST", "PORT",
]
