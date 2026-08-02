"""
Sinkhole Tool — DNS Sinkholing via Hosts File
=============================================
Redirect malicious domains to 0.0.0.0 (or a local sinkhole IP) so any
attacker C2 / phishing / malware domain is neutralized at DNS level on
this host. Backs up the hosts file before every write.

Legal note: this only modifies THIS machine's local DNS resolution —
it does not touch third-party infrastructure.
"""

from __future__ import annotations

import shutil
import tempfile
from datetime import datetime
from pathlib import Path
from typing import List

from ..config import DATA_DIR, HOSTS_BACKUP

HOSTS_PATH = Path(r"C:\Windows\System32\drivers\etc\hosts")
SINKHOLE_IP = "0.0.0.0"
MARKER_START = "# === ActiveCyberOffense Sinkhole === "
MARKER_END = "# === End ActiveCyberOffense Sinkhole ==="


def _read_hosts() -> List[str]:
    if not HOSTS_PATH.exists():
        return []
    try:
        return HOSTS_PATH.read_text(encoding="utf-8", errors="replace").splitlines()
    except Exception:
        return []


def _backup_hosts() -> str:
    HOSTS_BACKUP.parent.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup = DATA_DIR / f"hosts.backup.{stamp}"
    try:
        shutil.copy2(HOSTS_PATH, backup)
    except Exception:
        pass
    return str(backup)


def _write_hosts(lines: List[str]) -> bool:
    try:
        tmp = HOSTS_PATH.with_suffix(".tmp")
        tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
        HOSTS_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")
        try:
            tmp.unlink()
        except OSError:
            pass
        return True
    except PermissionError:
        return False


def _normalize_domain(domain: str) -> str:
    domain = domain.strip().lower()
    for prefix in ("http://", "https://", "www."):
        if domain.startswith(prefix):
            domain = domain[len(prefix):]
    return domain.rstrip("/").split("/")[0].split(":")[0]


def sinkhole_domain(domain: str) -> dict:
    """Add a domain to the hosts-file sinkhole."""
    domain = _normalize_domain(domain)
    if not domain:
        return {"ok": False, "action": "sinkhole", "target": domain,
                "message": "Empty domain."}

    lines = _read_hosts()
    # Remove old sinkhole block
    clean: List[str] = []
    in_block = False
    for ln in lines:
        if ln.strip().startswith(MARKER_START):
            in_block = True
            continue
        if ln.strip().startswith(MARKER_END):
            in_block = False
            continue
        if not in_block:
            clean.append(ln)

    existing = [ln for ln in clean if ln.lower().endswith(domain) and " " in ln]
    if any(ln.strip().split()[0] == SINKHOLE_IP and ln.strip().split()[-1] == domain
           for ln in existing):
        return {"ok": True, "action": "sinkhole", "target": domain,
                "message": "Already sinkholed."}

    backup = _backup_hosts()
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    clean.append(f"{MARKER_START} added {stamp}")
    clean.append(f"{SINKHOLE_IP}\t{domain}")
    clean.append(f"{SINKHOLE_IP}\twww.{domain}")
    clean.append(MARKER_END)

    if _write_hosts(clean):
        return {"ok": True, "action": "sinkhole", "target": domain,
                "message": f"Sinkholed -> {SINKHOLE_IP} (backup: {backup})"}
    return {"ok": False, "action": "sinkhole", "target": domain,
            "message": "Write failed — run as Administrator."}


def unsinkhole_domain(domain: str) -> dict:
    """Remove a domain from the hosts-file sinkhole."""
    domain = _normalize_domain(domain)
    lines = _read_hosts()
    kept: List[str] = []
    removed = False
    in_block = False
    for ln in lines:
        if ln.strip().startswith(MARKER_START):
            in_block = True
            continue
        if ln.strip().startswith(MARKER_END):
            in_block = False
            continue
        if in_block:
            parts = ln.split()
            if len(parts) >= 2 and parts[-1].lower() in (domain, f"www.{domain}"):
                removed = True
                continue
            kept.append(ln)
        else:
            kept.append(ln)

    if removed and _write_hosts(kept):
        return {"ok": True, "action": "unsinkhole", "target": domain,
                "message": "Removed from sinkhole."}
    return {"ok": removed, "action": "unsinkhole", "target": domain,
            "message": "Not found or write failed."}


def list_sinkholes() -> dict:
    """List currently sinkholed domains."""
    lines = _read_hosts()
    domains: List[str] = []
    in_block = False
    for ln in lines:
        if ln.strip().startswith(MARKER_START):
            in_block = True
            continue
        if ln.strip().startswith(MARKER_END):
            in_block = False
            continue
        if in_block:
            parts = ln.split()
            if len(parts) >= 2 and parts[0] == SINKHOLE_IP and not parts[-1].startswith("www."):
                domains.append(parts[-1])
    return {"ok": True, "count": len(domains), "domains": domains}


if __name__ == "__main__":
    import sys
    d = sys.argv[1] if len(sys.argv) > 1 else input("Domain to sinkhole: ")
    print(sinkhole_domain(d))
