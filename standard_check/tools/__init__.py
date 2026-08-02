"""
Standard Check — Decentralized Tool Scripts
===========================================
Each standard-check capability is its OWN standalone Python script
(JSON-out, runnable as its own process):

    python standard_check/tools/system_baseline.py
    python standard_check/tools/process_review.py
    python standard_check/tools/network_review.py
    python standard_check/tools/security_posture.py
    python standard_check/tools/persistence_audit.py

The comprehensive one-time / continuous checks are separate scripts:
    python standard_check/run_once.py        # One-Time button
    python standard_check/monitor.py         # Monitor button
"""

from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent

# order of execution for the comprehensive check
TOOL_ORDER = [
    "system_baseline.py",
    "process_review.py",
    "network_review.py",
    "security_posture.py",
    "persistence_audit.py",
]

LAYER_NAMES = {
    "system_baseline.py": "System Baseline",
    "process_review.py": "Process Review",
    "network_review.py": "Network Connections",
    "security_posture.py": "Security Posture",
    "persistence_audit.py": "Persistence",
}
