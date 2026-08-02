"""
Database Bridge — Pull Confirmed Attacker Targets from the Defense DB
=====================================================================
Reads the shared `database/findings.json` (written by the defense tiers)
and extracts confirmed network findings (attacker IPs / remote endpoints)
so the offense portal can offer one-click counter-strikes against them.

The bridge only READS the shared DB — defense and offense stay fully
synchronized without coupling.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, List

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
DB_FILE = PROJECT_ROOT / "database" / "findings.json"

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN_RE = re.compile(r"\b([a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}\b")


def _valid_ip(ip: str) -> bool:
    try:
        import ipaddress
        o = ipaddress.ip_address(ip)
        return not (o.is_private or o.is_loopback or o.is_link_local
                    or o.is_multicast or o.is_reserved)
    except Exception:
        return False


def _extract_remote(text: str) -> str:
    """Pull the first public IP from a remote endpoint string like 1.2.3.4:81."""
    m = _IP_RE.search(text or "")
    if m and _valid_ip(m.group(0)):
        return m.group(0)
    return ""


def get_attacker_targets(limit: int = 50) -> List[Dict]:
    """Return confirmed network findings from the shared defense DB."""
    if not DB_FILE.exists():
        return []
    try:
        db = json.loads(DB_FILE.read_text(encoding="utf-8"))
    except Exception:
        return []

    findings = db.get("findings", db if isinstance(db, list) else [])
    if isinstance(findings, dict):
        findings = list(findings.values())
    targets: List[Dict] = []
    seen = set()
    for f in findings[:500]:
        cat = (f.get("category") or "").lower()
        if cat not in ("network", "net", "persistence", "process"):
            continue
        # pull remote endpoint from tier details
        remote = ""
        for tier in ("standard", "agentic", "advanced"):
            d = (f.get("tier_results") or {}).get(tier, {}).get("detail", {})
            remote = remote or str(d.get("remote") or d.get("name") or "")
        remote = remote or str(f.get("key") or "")
        ip = _extract_remote(remote)
        if not ip:
            continue
        if ip in seen:
            continue
        seen.add(ip)
        status = f.get("status") or "unreviewed"
        level = f.get("flag_level") or 1
        targets.append({
            "ip": ip,
            "category": cat,
            "status": status,
            "flag_level": level,
            "remote": remote[:80],
            "finding_key": f.get("key", ""),
            "flagged_at": f.get("updated_at") or f.get("created_at") or "",
        })
        if len(targets) >= limit:
            break
    return targets


def summary() -> Dict:
    """Quick stats for the portal header."""
    targets = get_attacker_targets(500)
    confirmed = [t for t in targets if t["status"] == "confirmed"]
    return {
        "ok": True,
        "total_remote_ips": len(targets),
        "confirmed": len(confirmed),
        "unreviewed": len(targets) - len(confirmed),
        "db_file": str(DB_FILE),
    }


if __name__ == "__main__":
    import json as _json
    print(_json.dumps(summary(), indent=2))
    for t in get_attacker_targets(10):
        print(f"  {t['ip']:<18} {t['status']:<12} {t['category']}")
