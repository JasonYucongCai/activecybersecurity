"""
ActiveCyberOffense — Counter-Strike Toolkit
===========================================
One-click counter-measures against confirmed attackers.

The platform is built on **legal active-defense** countermeasures only:
  - Block attacker IPs at the Windows Firewall
  - Sinkhole malicious domains (hosts file)
  - File abuse reports to the attacker's ISP / CERT
  - OSINT enrichment (whois / RDAP / DNS / Shodan / GreyNoise)
  - Tarpit deception (slow attacker connections to local services)

All bundled Python packages are permissively licensed (MIT / BSD / ISC /
Apache-2.0) — no copyleft dependencies.
"""

from .engine import StrikeEngine, run_action, get_log, clear_log

__version__ = "0.2.0"
__all__ = ["StrikeEngine", "run_action", "get_log", "clear_log", "__version__"]
