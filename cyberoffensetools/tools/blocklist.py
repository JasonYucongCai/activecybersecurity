"""
Blocklist Tool — Windows Firewall IP Blocking
=============================================
One-click permanent block of an attacker IP / CIDR at the local
Windows Firewall. Uses built-in `netsh advfirewall` — zero external
dependencies, pure self-defense.

Requires Administrator privileges to modify firewall rules.
"""

from __future__ import annotations

import ipaddress
import subprocess
import sys
from typing import List, Tuple

from ..config import FIREWALL_RULE_PREFIX


def _validate_target(target: str) -> str:
    """Normalize and validate an IP or CIDR target."""
    target = target.strip()
    if "/" in target:
        ipaddress.ip_network(target, strict=False)  # raises on invalid
    else:
        ipaddress.ip_address(target)                # raises on invalid
    return target


def _netsh(args: List[str]) -> Tuple[bool, str]:
    """Run netsh and return (ok, message)."""
    try:
        cmd = ["netsh", "advfirewall", "firewall"] + args
        proc = subprocess.run(
            cmd, capture_output=True, text=True,
            encoding="utf-8", errors="replace",
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            timeout=30,
        )
        out = (proc.stdout or "") + (proc.stderr or "")
        return proc.returncode == 0, out.strip() or "ok"
    except FileNotFoundError:
        return False, "netsh not found (Windows only)"
    except subprocess.TimeoutExpired:
        return False, "netsh timed out"


def block_ip(target: str, note: str = "") -> dict:
    """Block an attacker IP or CIDR at the Windows Firewall.

    Returns a dict: {ok, action, target, rule, message}
    """
    try:
        target = _validate_target(target)
    except ValueError as e:
        return {"ok": False, "action": "block", "target": target,
                "message": f"Invalid IP/CIDR: {e}"}

    rule_name = f"{FIREWALL_RULE_PREFIX}{target.replace('/', '_')}"
    # Remove any previous rule with the same name first (idempotent).
    _netsh(["delete", "rule", f"name={rule_name}"])

    ok, msg = _netsh([
        "add", "rule", f"name={rule_name}",
        "dir=in", "action=block", "enable=yes",
        f"remoteip={target}",
        "profile=any",
        f"description=ActiveCyberOffense auto-block {'(' + note + ')' if note else ''}",
    ])
    return {"ok": ok, "action": "block", "target": target,
            "rule": rule_name, "message": msg}


def unblock_ip(target: str) -> dict:
    """Remove a firewall block previously created by this toolkit."""
    try:
        target = _validate_target(target)
    except ValueError:
        target = target.strip()
    rule_name = f"{FIREWALL_RULE_PREFIX}{target.replace('/', '_')}"
    ok, msg = _netsh(["delete", "rule", f"name={rule_name}"])
    return {"ok": ok, "action": "unblock", "target": target,
            "rule": rule_name, "message": msg}


def list_blocks() -> dict:
    """List all ActiveCyberOffense firewall block rules."""
    ok, out = _netsh(["show", "rule", f"name={FIREWALL_RULE_PREFIX}all"])
    rules: List[str] = []
    if ok:
        for line in out.splitlines():
            line = line.strip()
            if line.startswith(FIREWALL_RULE_PREFIX):
                rules.append(line.replace(FIREWALL_RULE_PREFIX, "").replace("_", "/"))
    return {"ok": ok, "count": len(rules), "rules": rules, "raw": out[:2000]}


if __name__ == "__main__":
    # CLI:  python blocklist.py 1.2.3.4
    t = sys.argv[1] if len(sys.argv) > 1 else input("IP/CIDR to block: ")
    print(block_ip(t))
