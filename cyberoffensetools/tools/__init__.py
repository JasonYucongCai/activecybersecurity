"""
ActiveCyberOffense — Counter-Strike Tool Library
================================================
Legal active-defense countermeasures. All tools act on YOUR OWN system
(firewall, hosts file, local listeners) or public passive-intel APIs.
No unauthorized access to third-party systems is performed.

Tools are exposed two ways:
  1. Flat functions (legacy / direct use)
  2. IPP BaseTool subclasses registered in the shared ToolRegistry
     (side-effect registration happens on import via `ipp_tools`).
"""

from .blocklist import block_ip, unblock_ip, list_blocks
from .sinkhole import sinkhole_domain, unsinkhole_domain, list_sinkholes
from .abuse_report import generate_abuse_report, abuse_contact_for
from .osint import enrich_target, resolve_target
from .tarpit import Tarpit, start_tarpit, stop_tarpit
from . import ipp_tools  # noqa: F401 — side-effect: registers IPP tools

__all__ = [
    "block_ip", "unblock_ip", "list_blocks",
    "sinkhole_domain", "unsinkhole_domain", "list_sinkholes",
    "generate_abuse_report", "abuse_contact_for",
    "enrich_target", "resolve_target",
    "Tarpit", "start_tarpit", "stop_tarpit",
    "ipp_tools",
]
