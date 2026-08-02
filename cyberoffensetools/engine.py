"""
ActiveCyberOffense — Strike Engine
==================================
Orchestrates one-click counter-strike actions against confirmed
attackers. Every action is a legal, local, active-defense measure:

  action          what it does
  ─────────────   ──────────────────────────────────────────────
  enrich          passive OSINT on the attacker (whois/DNS/Shodan)
  block           firewall block of attacker IP (netsh)
  sinkhole        DNS sinkhole of attacker domain (hosts file)
  tarpit          deception listener that stalls attacker traffic
  report          generate formal abuse report for ISP/CERT
  full_strike     run enrich → block → sinkhole → report (+tarpit)

All actions are audited to cyberoffensetools/logs/strike_log.jsonl
"""

from __future__ import annotations

import json
import threading
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from .config import LOG_DIR
from .tools import (
    block_ip, unblock_ip, list_blocks,
    sinkhole_domain, unsinkhole_domain, list_sinkholes,
    generate_abuse_report, abuse_contact_for,
    enrich_target, resolve_target,
    start_tarpit, stop_tarpit,
)
from .tools.db_bridge import get_attacker_targets, summary as db_summary

LOG_FILE = LOG_DIR / "strike_log.jsonl"

_lock = threading.Lock()


def _now() -> str:
    return datetime.now().isoformat(timespec="seconds")


def _audit(entry: Dict[str, Any]) -> None:
    with _lock:
        LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        with LOG_FILE.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, default=str) + "\n")


def _record_to_kg(entry: Dict[str, Any]) -> None:
    """KGP integration — record each strike as a knowledge-graph fact.

    attacker(ip) ──struck_by──▶ action
    action ──result──▶ outcome
    """
    try:
        from ipp import get_knowledge_graph
        kg = get_knowledge_graph()
        action = entry.get("action", "strike")
        target = entry.get("target") or entry.get("ip") or ""
        if not target:
            return
        tgt = f"target:{target}"
        act = f"action:{action}:{target}"
        kg.add_node(tgt, "attacker", str(target),
                    {"action": action, "at": entry.get("at", "")})
        kg.add_node(act, "action", action,
                    {"target": target, "ok": entry.get("ok", False),
                     "at": entry.get("at", "")})
        kg.add_edge(tgt, act, "struck_by")
        if entry.get("completed"):
            kg.add_edge(act, f"target:{target}", "completed")
        kg.save()
    except Exception:
        pass  # KG recording must never break a strike


class StrikeEngine:
    """One-click counter-strike orchestrator."""

    def __init__(self) -> None:
        self._tarpit_port = 4444
        self._tarpit_running = False

    # ── individual actions ──────────────────────────────────
    def enrich(self, target: str) -> dict:
        r = enrich_target(target)
        r["action"] = "enrich"
        r["at"] = _now()
        _audit(r)
        _record_to_kg(r)
        return r

    def block(self, target: str, note: str = "") -> dict:
        # Auto-resolve domain/URL → IP so firewall blocking works on hosts too.
        block_target = target.strip()
        try:
            import ipaddress
            try:
                ipaddress.ip_address(block_target)                  # plain IP
            except ValueError:
                try:
                    ipaddress.ip_network(block_target, strict=False)  # CIDR
                except ValueError:
                    r = resolve_target(block_target)                # domain/URL
                    if r.get("ok"):
                        block_target = r["ip"]
        except Exception:
            pass
        r = block_ip(block_target, note=note)
        r["action"] = "block"
        r["at"] = _now()
        r["original_target"] = target
        _audit(r)
        _record_to_kg(r)
        return r

    def unblock(self, target: str) -> dict:
        r = unblock_ip(target)
        r["action"] = "unblock"
        r["at"] = _now()
        _audit(r)
        _record_to_kg(r)
        return r

    def sinkhole(self, target: str) -> dict:
        r = sinkhole_domain(target)
        r["action"] = "sinkhole"
        r["at"] = _now()
        _audit(r)
        _record_to_kg(r)
        return r

    def unsinkhole(self, target: str) -> dict:
        r = unsinkhole_domain(target)
        r["action"] = "unsinkhole"
        r["at"] = _now()
        _audit(r)
        _record_to_kg(r)
        return r

    def report(self, target: str, evidence: Optional[Dict] = None) -> dict:
        r = generate_abuse_report(target, evidence=evidence)
        r["action"] = "report"
        r["at"] = _now()
        _audit(r)
        _record_to_kg(r)
        return r

    def tarpit(self, start: bool = True) -> dict:
        if start:
            r = start_tarpit(self._tarpit_port)
            if r.get("ok"):
                self._tarpit_running = True
            r["action"] = "tarpit"
        else:
            r = stop_tarpit()
            self._tarpit_running = False
            r["action"] = "tarpit_stop"
        r["at"] = _now()
        _audit(r)
        _record_to_kg(r)
        return r

    def contact(self, target: str) -> dict:
        r = abuse_contact_for(target)
        r["action"] = "contact"
        r["at"] = _now()
        _audit(r)
        _record_to_kg(r)
        return r

    # ── playbook: full strike ───────────────────────────────
    def full_strike(self, target: str, note: str = "",
                    with_tarpit: bool = False) -> dict:
        """Run the full one-click counter-strike playbook."""
        steps: List[dict] = []
        started = _now()

        steps.append({"name": "enrich", "result": self.enrich(target)})
        steps.append({"name": "block", "result": self.block(target, note=note)})

        # if target looks like a domain, also sinkhole it
        resolved = resolve_target(target)
        if resolved.get("kind") == "domain":
            steps.append({"name": "sinkhole", "result": self.sinkhole(target)})

        steps.append({"name": "report", "result": self.report(target)})

        if with_tarpit:
            steps.append({"name": "tarpit", "result": self.tarpit(start=True)})

        summary = {
            "ok": all(s["result"].get("ok", False) for s in steps),
            "action": "full_strike",
            "target": target,
            "steps": [s["name"] for s in steps],
            "completed": [s["name"] for s in steps if s["result"].get("ok")],
            "failed": [s["name"] for s in steps if not s["result"].get("ok")],
            "at": _now(),
            "started": started,
        }
        _audit(summary)
        _record_to_kg(summary)
        return summary

    # ── IPP registry execution (4-stage pipeline) ───────────
    def ipp_execute(self, action: str, target: str = "", note: str = "",
                    approved: bool = False) -> dict:
        """Execute a counter-strike via the shared IPP ToolRegistry.

        The pipeline applies resolve→validate→prepare→invoke; dangerous
        tools (block/sinkhole) are gated on `approved`.
        """
        from .tools.api import execute
        from ipp.pipeline import ToolContext

        ctx = ToolContext(user_approved=approved,
                          extra={"target": target, "note": note})
        args = {}
        if target:
            args["target"] = target
        if note:
            args["note"] = note
        if action == "tarpit":
            action = "tarpit_start"
        if action in ("targets",):
            action = "list_targets"
        if action == "status":
            action = "status"
        result = execute(action, args, ctx)
        out = {
            "ok": result.ok,
            "action": action,
            "target": target,
            "message": result.error or result.content[:400],
            "content": result.content[:1000],
            "ipp_pipeline": True,
            "at": _now(),
        }
        _audit(out)
        _record_to_kg(out)
        return out

    # ── status ──────────────────────────────────────────────
    def status(self) -> dict:
        return {
            "ok": True,
            "tarpit": self._tarpit_running,
            "tarpit_port": self._tarpit_port,
            "firewall_blocks": list_blocks(),
            "sinkholes": list_sinkholes(),
            "targets_in_db": db_summary(),
        }


_engine: Optional[StrikeEngine] = None
_engine_lock = threading.Lock()


def get_engine() -> StrikeEngine:
    global _engine
    with _engine_lock:
        if _engine is None:
            _engine = StrikeEngine()
        return _engine


def run_action(action: str, target: str = "", note: str = "",
               with_tarpit: bool = False, approved: bool = False) -> dict:
    """Public entry point used by the portal server & agent."""
    eng = get_engine()
    action = (action or "").lower().strip()

    # IPP pipeline execution (prefixed "ipp:" or explicit flag)
    if action.startswith("ipp:"):
        return eng.ipp_execute(action[4:], target=target, note=note,
                               approved=approved)
    if action == "full_strike":
        return eng.full_strike(target, note=note, with_tarpit=with_tarpit)
    if action == "enrich":
        return eng.enrich(target)
    if action == "block":
        return eng.block(target, note=note)
    if action == "unblock":
        return eng.unblock(target)
    if action == "sinkhole":
        return eng.sinkhole(target)
    if action == "unsinkhole":
        return eng.unsinkhole(target)
    if action == "report":
        return eng.report(target, evidence={"trigger": note} if note else None)
    if action == "contact":
        return eng.contact(target)
    if action == "tarpit_start":
        return eng.tarpit(start=True)
    if action == "tarpit_stop":
        return eng.tarpit(start=False)
    if action == "targets":
        return {"ok": True, "action": "targets", "targets": get_attacker_targets(),
                "summary": db_summary()}
    if action == "status":
        return eng.status()
    return {"ok": False, "action": action, "message": f"Unknown action: {action}"}


def get_log(limit: int = 100) -> List[Dict]:
    """Read the last N audit log entries (newest first)."""
    if not LOG_FILE.exists():
        return []
    lines = LOG_FILE.read_text(encoding="utf-8").splitlines()
    entries: List[Dict] = []
    for ln in lines[-limit * 3:]:
        try:
            entries.append(json.loads(ln))
        except Exception:
            continue
    return list(reversed(entries))


def clear_log() -> dict:
    with _lock:
        LOG_FILE.unlink(missing_ok=True)
        return {"ok": True, "message": "Strike log cleared."}
