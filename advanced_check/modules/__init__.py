"""
Advanced Active Cybersecurity Defense — Module Package

This package contains all cutting-edge modules for the Tier 3
Advanced Check framework, addressing the limitations of Tiers 1 & 2.

Modules:
- deepseek_agent:    LLM-powered triage and agentic analysis via DeepSeek V4
- statistical_anomaly: Z-score and Mahalanobis distance-based anomaly scoring
- mitre_mapper:      Automatic MITRE ATT&CK technique mapping
- threat_intel:      VirusTotal, AbuseIPDB, OTX enrichment
- etw_consumer:      ETW kernel event tracing and Sysmon parsing
- memory_forensics:  Process injection detection and Volatility 3 integration
- pe_analyzer:       PE header deep analysis (sections, imports, entropy)
- sigma_engine:      Sigma rule generation and detection pack export
"""

__version__ = "0.2.0"
__author__ = "ActiveCyberDefense"
__all__ = [
    "deepseek_agent",
    "statistical_anomaly",
    "mitre_mapper",
    "threat_intel",
    "etw_consumer",
    "memory_forensics",
    "pe_analyzer",
    "sigma_engine",
]
