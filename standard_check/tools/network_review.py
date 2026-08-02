#!/usr/bin/env python3
"""
Standard Check — Tool 3/5: Network Review
=========================================
Standalone script: flags sensitive listening ports and public remote
endpoints. Prints JSON; writes L1 network findings to the DB.

Run it as its own process:
    python standard_check/tools/network_review.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import psutil

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from database import SENSITIVE_PORTS, COMMON_PORTS, ip_scope


def run() -> dict:
    layer = {"name": "Network Connections", "total": 0, "flagged": 0, "details": []}
    for conn in psutil.net_connections(kind="inet"):
        try:
            ra, la = conn.raddr, conn.laddr
            rip = getattr(ra, "ip", None) if ra else None
            rp = getattr(ra, "port", None) if ra else None
            lip = getattr(la, "ip", None) if la else None
            lp = getattr(la, "port", None) if la else None
            st = str(conn.status)
            fl = []
            if st == "LISTEN" and lp in SENSITIVE_PORTS:
                fl.append("sensitive_port")
            if rip and ip_scope(rip) == "public":
                fl.append("public_endpoint")
            if rp and rp not in COMMON_PORTS and rip and ip_scope(rip) == "public":
                fl.append("unusual_port")
            layer["total"] += 1
            if fl:
                layer["flagged"] += 1
                proc_name = ""
                if conn.pid:
                    try:
                        proc_name = psutil.Process(conn.pid).name()
                    except Exception:
                        pass
                layer["details"].append({
                    "status": st,
                    "local": f"{lip}:{lp}",
                    "remote": f"{rip}:{rp}" if rip else "—",
                    "scope": ip_scope(rip) if rip else "—",
                    "process": proc_name, "flags": fl,
                })
        except Exception:
            pass

    # write L1 findings
    try:
        from database import upsert_finding
        for d in layer["details"]:
            remote = d.get("remote", "0.0.0.0:0")
            key = remote.split(":")[0] if ":" in remote else remote
            upsert_finding("standard", "network", f"conn:{key}", flag_level=1,
                           flags=d.get("flags", []),
                           detail={"status": d.get("status", ""),
                                   "remote": d.get("remote", ""),
                                   "process": d.get("process", "")})
    except Exception:
        pass
    return layer


def main():
    sys.stdout.buffer.write(json.dumps(run(), ensure_ascii=True).encode("utf-8"))


if __name__ == "__main__":
    main()
