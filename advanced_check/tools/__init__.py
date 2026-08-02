"""
Advanced Check — Decentralized Tool Scripts
===========================================
Each advanced-check capability is its OWN standalone Python script
(JSON-out, runnable as its own process):

    python advanced_check/tools/statistical_anomaly.py
    python advanced_check/tools/mitre_mapper.py
    python advanced_check/tools/memory_forensics.py
    python advanced_check/tools/sigma_engine.py
    python advanced_check/tools/pe_analyzer.py
    python advanced_check/tools/threat_intel.py
    python advanced_check/tools/deepseek_agent.py
    python advanced_check/tools/etw_consumer.py
    python advanced_check/tools/deep_analyze.py   ← L2→L3 upgrade

The comprehensive one-time / continuous checks are separate scripts:
    python advanced_check/run_once.py        # One-Time button
    python advanced_check/monitor.py         # Monitor button
"""

from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent

TOOL_ORDER = [
    "statistical_anomaly.py",
    "mitre_mapper.py",
    "memory_forensics.py",
    "sigma_engine.py",
    "pe_analyzer.py",
    "threat_intel.py",
    "deepseek_agent.py",
    "etw_consumer.py",
    "deep_analyze.py",
]

MODULE_NAMES = {
    "statistical_anomaly.py": "Statistical Anomaly",
    "mitre_mapper.py": "MITRE ATT&CK",
    "memory_forensics.py": "Memory Forensics",
    "sigma_engine.py": "Sigma Engine",
    "pe_analyzer.py": "PE Analyzer",
    "threat_intel.py": "Threat Intelligence",
    "deepseek_agent.py": "DeepSeek API",
    "etw_consumer.py": "ETW Consumer",
    "deep_analyze.py": "Deep Analysis",
}
