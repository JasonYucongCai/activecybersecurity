"""
Counter-Strike Weapons — ActiveCyberOffense
===========================================
High-level counter-strike actions the agent can call. These wrap the
`cyberoffensetools` engine (block / sinkhole / report / enrich / tarpit)
and add local-neutralization powers:

  • firewall_block / firewall_unblock   — cut attacker channel at firewall
  • sinkhole / unsinkhole               — kill malicious domain locally
  • abuse_report / abuse_contact        — notify attacker's ISP/CERT
  • enrich                              — passive OSINT on the attacker
  • tarpit_start / tarpit_stop          — deception listener
  • list_targets                        — confirmed attackers from defense DB
  • full_strike                         — orchestrated one-click playbook
  • status                              — current countermeasure state

Every call is audited by the underlying engine (strike_log.jsonl).
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Dict, Optional

# cyberoffensetools lives at the project root — make sure it is importable.
_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

import cyberoffensetools as _aco


def _aco_run(action: str, target: str = "", note: str = "") -> Dict:
    try:
        return _aco.run_action(action, target=target, note=note)
    except Exception as e:
        return {"ok": False, "action": action, "message": str(e)}


# ── Individual weapons ────────────────────────────────────────

def weapon_enrich(target: str) -> Dict:
    return _aco_run("enrich", target=target)


def weapon_block(target: str, note: str = "") -> Dict:
    return _aco_run("block", target=target, note=note)


def weapon_unblock(target: str) -> Dict:
    return _aco_run("unblock", target=target)


def weapon_sinkhole(target: str) -> Dict:
    return _aco_run("sinkhole", target=target)


def weapon_unsinkhole(target: str) -> Dict:
    return _aco_run("unsinkhole", target=target)


def weapon_report(target: str, note: str = "") -> Dict:
    return _aco_run("report", target=target, note=note)


def weapon_contact(target: str) -> Dict:
    return _aco_run("contact", target=target)


def weapon_tarpit_start() -> Dict:
    return _aco_run("tarpit_start")


def weapon_tarpit_stop() -> Dict:
    return _aco_run("tarpit_stop")


def weapon_full_strike(target: str, note: str = "", with_tarpit: bool = False) -> Dict:
    return _aco_run("full_strike", target=target, note=note)


def weapon_list_targets(limit: int = 30) -> Dict:
    try:
        from cyberoffensetools.tools.db_bridge import get_attacker_targets, summary
        return {"ok": True, "targets": get_attacker_targets(limit), "summary": summary()}
    except Exception as e:
        return {"ok": False, "message": str(e)}

def weapon_status() -> Dict:
    return _aco_run("status")


def weapon_ps(script: str, timeout: int = 60) -> Dict:
    """Run an arbitrary PowerShell script on this host."""
    from .powershell import run_powershell
    return run_powershell(script, timeout=timeout)


def weapon_recon(kind: str) -> Dict:
    """Run a built-in read-only local recon snippet."""
    from .powershell import run_recon
    return run_recon(kind)


def weapon_ps_history(limit: int = 20) -> Dict:
    from .powershell import ps_history
    return {"ok": True, "entries": ps_history(limit)}
