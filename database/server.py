"""
database — Database Server Process (concurrent SQL)
===================================================
A standalone SQLite database server behind a thread-safe HTTP JSON-RPC
endpoint on 127.0.0.1:8767. Runs in its OWN process.

CONCURRENCY (the "SQL" the platform runs on):
  • journal_mode=WAL            — readers and writer never block each other
  • busy_timeout=5000           — wait up to 5s on a locked writer
  • thread-local connections    — every request thread gets its own read
                                  connection → UNLIMITED CONCURRENT READS
  • _write_lock + shared write  — writes serialized; WAL lets readers
    connection                    proceed DURING a write

  Reads:  no lock — N threads read simultaneously.
  Writes: serialized by _write_lock (SQLite single-writer) while reads
          continue concurrently thanks to WAL.

  • every write also exports database/findings.json (legacy compat)
  • JSON-RPC style: POST /rpc {"method":..., "params":{...}}

Methods (mirror the legacy tiers/database.py API):
  upsert_finding, get_findings, get_findings_by_tier, get_unreviewed,
  clear_all, update_system_state, get_system_state, get_stats,
  get_full_state, save_monitor_status, get_monitor_status, health
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import threading
from collections import defaultdict
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DB_DIR = PROJECT_ROOT / "database"
DB_PATH = DB_DIR / "findings.db"
JSON_EXPORT = DB_DIR / "findings.json"          # legacy backward-compat export
HISTORY_DIR = DB_DIR / "history"

HOST = "127.0.0.1"
PORT = 8767

from database.schema import SCHEMA  # noqa: E402

# ── Concurrency primitives ──────────────────────────────────
# thread-local read connections → concurrent reads
_tl = threading.local()
# single write connection + lock → serialized writes (WAL allows reads during)
_wconn: Optional[sqlite3.Connection] = None
_write_lock = threading.RLock()
_schema_lock = threading.Lock()


def _now() -> str:
    return datetime.now().isoformat(timespec="seconds")


def _connect() -> sqlite3.Connection:
    DB_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False, timeout=10)
    conn.row_factory = sqlite3.Row
    with _schema_lock:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.executescript(SCHEMA)
        conn.commit()
    return conn


def _read_conn() -> sqlite3.Connection:
    """Thread-local connection — N threads read concurrently."""
    conn = getattr(_tl, "conn", None)
    if conn is None:
        conn = _connect()
        _tl.conn = conn
    return conn


def _write_conn() -> sqlite3.Connection:
    """Shared write connection, guarded by _write_lock (single writer)."""
    global _wconn
    if _wconn is None:
        _wconn = _connect()
    return _wconn


# ════════════════════════════════════════════════════════════════
# Core operations
# ════════════════════════════════════════════════════════════════

def _export_json() -> None:
    try:
        data = get_full_state()
        JSON_EXPORT.write_text(json.dumps(data, indent=2, default=str),
                               encoding="utf-8")
    except Exception:
        pass


def _hash_id(category: str, key: str) -> str:
    import hashlib
    return hashlib.sha256(f"{category}:{key}".encode()).hexdigest()[:16]


def upsert_finding(tier: str, category: str, key: str, flag_level: int = 1,
                   status: str = "unreviewed", severity: str = "medium",
                   flags: Optional[List[str]] = None,
                   detail: Optional[Dict] = None,
                   mitre_techniques: Optional[List[str]] = None) -> Dict:
    with _write_lock:                       # WRITE — serialized
        conn = _write_conn()
        fid = _hash_id(category, key)
        now = _now()
        row = conn.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()

        if row is None:
            conn.execute(
                "INSERT INTO findings(id, category, key, severity, flag_level,"
                " status, mitre_techniques, tier_results, created, last_updated)"
                " VALUES(?,?,?,?,?,?,?,?,?,?)",
                (fid, category, key, severity, flag_level, status,
                 json.dumps(mitre_techniques or []), "{}", now, now))
            row = conn.execute("SELECT * FROM findings WHERE id=?",
                               (fid,)).fetchone()

        finding = dict(row)
        tier_results = json.loads(finding["tier_results"] or "{}")
        tier_results[tier] = {
            "flag_level": flag_level, "severity": severity, "status": status,
            "flags": flags or [], "detail": detail or {},
            "mitre_techniques": mitre_techniques or [], "timestamp": now,
        }
        max_level = max([t.get("flag_level", 0) for t in tier_results.values()]
                        + [flag_level])
        tier_order = ["standard", "agentic", "advanced"]
        final_status, final_severity, final_mitre = status, severity, mitre_techniques or []
        for t in reversed(tier_order):
            if t in tier_results:
                final_status = tier_results[t].get("status", "unreviewed")
                final_severity = tier_results[t].get("severity", "medium")
                final_mitre = tier_results[t].get("mitre_techniques", [])
                break
        conn.execute(
            "UPDATE findings SET severity=?, flag_level=?, status=?,"
            " mitre_techniques=?, tier_results=?, last_updated=? WHERE id=?",
            (final_severity, max_level, final_status,
             json.dumps(final_mitre), json.dumps(tier_results, default=str), now, fid))
        conn.commit()
        updated = dict(conn.execute("SELECT * FROM findings WHERE id=?",
                                    (fid,)).fetchone())
        updated["tier_results"] = tier_results
        _export_json()
        return updated


def get_findings(tier: Optional[str] = None, flag_level: Optional[int] = None,
                 status: Optional[str] = None,
                 category: Optional[str] = None) -> List[Dict]:
    conn = _read_conn()                     # READ — concurrent, no lock
    sql = "SELECT * FROM findings WHERE 1=1"
    args: List = []
    if tier:
        sql += " AND tier_results LIKE ?"
        args.append(f'%"{tier}"%')
    if flag_level is not None:
        sql += " AND flag_level=?"
        args.append(flag_level)
    if status:
        sql += " AND status=?"
        args.append(status)
    if category:
        sql += " AND category=?"
        args.append(category)
    sql += " ORDER BY last_updated DESC"
    rows = conn.execute(sql, args).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["tier_results"] = json.loads(d["tier_results"] or "{}")
        try:
            d["mitre_techniques"] = json.loads(d["mitre_techniques"] or "[]")
        except Exception:
            d["mitre_techniques"] = []
        out.append(d)
    return out


def get_findings_by_tier(tier: str) -> List[Dict]:
    return get_findings(tier=tier)


def get_unreviewed(flag_level: int = 1) -> List[Dict]:
    return [f for f in get_findings()
            if f.get("flag_level") == flag_level and f.get("status") == "unreviewed"]


def clear_all() -> None:
    with _write_lock:
        conn = _write_conn()
        conn.execute("DELETE FROM findings")
        conn.execute("DELETE FROM system_state")
        conn.commit()
        _export_json()


def update_system_state(metrics: Dict) -> None:
    with _write_lock:
        conn = _write_conn()
        now = _now()
        metrics["updated"] = now
        for k, v in metrics.items():
            conn.execute(
                "INSERT INTO system_state(key, value, updated) VALUES(?,?,?)"
                " ON CONFLICT(key) DO UPDATE SET value=excluded.value,"
                " updated=excluded.updated",
                (k, json.dumps(v, default=str), now))
        conn.commit()
        _export_json()


def get_system_state() -> Dict:
    conn = _read_conn()
    rows = conn.execute("SELECT key, value FROM system_state").fetchall()
    out = {}
    for r in rows:
        try:
            out[r["key"]] = json.loads(r["value"])
        except Exception:
            out[r["key"]] = r["value"]
    return out


def get_stats() -> Dict:
    conn = _read_conn()
    total = conn.execute("SELECT COUNT(*) c FROM findings").fetchone()["c"]
    by_level = defaultdict(int)
    by_status = defaultdict(int)
    for r in conn.execute("SELECT flag_level, status FROM findings"):
        by_level[r["flag_level"]] += 1
        by_status[r["status"]] += 1
    return {"total": total, "by_level": dict(by_level), "by_status": dict(by_status)}


def get_full_state() -> Dict:
    return {
        "system": get_system_state(),
        "stats": get_stats(),
        "findings": get_findings(),
    }


def save_monitor_status(tier_id: str, mode: str, results: Optional[Dict] = None) -> None:
    with _write_lock:
        conn = _write_conn()
        conn.execute(
            "INSERT INTO monitor_status(tier_id, mode, last_run, last_results)"
            " VALUES(?,?,?,?) ON CONFLICT(tier_id) DO UPDATE SET"
            " mode=excluded.mode, last_run=excluded.last_run,"
            " last_results=excluded.last_results",
            (tier_id, mode, _now(), json.dumps(results or {}, default=str)))
        conn.commit()


def get_monitor_status() -> Dict:
    conn = _read_conn()
    rows = conn.execute("SELECT * FROM monitor_status").fetchall()
    out = {}
    for r in rows:
        d = dict(r)
        try:
            d["last_results"] = json.loads(d["last_results"] or "{}")
        except Exception:
            d["last_results"] = {}
        out[d["tier_id"]] = d
    return out


# ════════════════════════════════════════════════════════════════
# RPC dispatch
# ════════════════════════════════════════════════════════════════

_METHODS = {
    "upsert_finding": upsert_finding,
    "get_findings": get_findings,
    "get_findings_by_tier": get_findings_by_tier,
    "get_unreviewed": get_unreviewed,
    "clear_all": clear_all,
    "update_system_state": update_system_state,
    "get_system_state": get_system_state,
    "get_stats": get_stats,
    "get_full_state": get_full_state,
    "save_monitor_status": save_monitor_status,
    "get_monitor_status": get_monitor_status,
}


def dispatch(method: str, params: Dict) -> Dict:
    fn = _METHODS.get(method)
    if fn is None:
        return {"ok": False, "error": f"Unknown method: {method}"}
    try:
        result = fn(**params) if isinstance(params, dict) else fn()
        return {"ok": True, "result": result}
    except TypeError as e:
        return {"ok": False, "error": f"Bad params for {method}: {e}"}
    except Exception as e:
        return {"ok": False, "error": str(e)}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send(self, code: int, body: bytes, ctype: str = "application/json"):
        self.send_response(code)
        self.send_header("Content-type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            self._send(200, json.dumps({"ok": True, "service": "database",
                                        "db": str(DB_PATH)}).encode())
        else:
            self._send(404, json.dumps({"ok": False, "error": "not found"}).encode())

    def do_POST(self):
        if self.path != "/rpc":
            self._send(404, json.dumps({"ok": False, "error": "not found"}).encode())
            return
        try:
            length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(length)) if length else {}
        except Exception:
            body = {}
        response = dispatch(body.get("method", ""), body.get("params", {}))
        self._send(200, json.dumps(response, default=str).encode())


def create_server(host: str = HOST, port: int = PORT) -> ThreadingHTTPServer:
    _connect()  # initialize schema + WAL eagerly
    return ThreadingHTTPServer((host, port), Handler)


def main():
    ap = argparse.ArgumentParser(description="database server")
    ap.add_argument("--host", default=HOST)
    ap.add_argument("--port", type=int, default=PORT)
    args = ap.parse_args()
    print("=" * 50)
    print("  DATABASE  (SQLite, own process, WAL concurrent)")
    print(f"  {DB_PATH}")
    print(f"  RPC: http://{args.host}:{args.port}/rpc")
    print("  Ctrl+C to stop\n")
    server = create_server(args.host, args.port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n  Done.")


if __name__ == "__main__":
    main()
