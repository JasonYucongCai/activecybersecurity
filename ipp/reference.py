"""
IPP — reference.py : RP — Reference Protocol
============================================
Self-contained reference manager for threat-intelligence artifacts
(adaptation of Codex Local's ArXiv-based ReferenceManager to the
cyber domain): a "search → store → tag → export" pipeline.

Sources: local threat-intel cache (data/threat_cache), abuse-contact
records, and OSINT artifacts — each Reference carries metadata so the
agent can cite evidence in abuse reports and findings.
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from .protocol import IPP, IPPInput, IPPOutput


@dataclass
class Reference:
    ref_id: str
    title: str
    source: str = "local"              # local | rdap | shodan | greynoise | abuseipdb | user
    kind: str = "evidence"             # evidence | technique | report | intel
    url: str = ""
    tags: List[str] = field(default_factory=list)
    notes: str = ""
    payload: Dict = field(default_factory=dict)
    created_at: str = field(default_factory=lambda: datetime.now().isoformat(timespec="seconds"))


class ReferenceManager(IPP):
    """Search → Store → Tag → Export pipeline for threat references."""

    name = "rp"

    def __init__(self, path: Optional[Path] = None):
        self._refs: Dict[str, Reference] = {}
        self._lock = threading.RLock()
        self._path = path
        if path is not None and path.exists():
            self.load(path)

    # ── Store ────────────────────────────────────────────────
    def add_reference(self, title: str, source: str = "local", kind: str = "evidence",
                      url: str = "", tags: Optional[List[str]] = None,
                      notes: str = "", payload: Optional[Dict] = None) -> Reference:
        with self._lock:
            ref_id = f"ref_{len(self._refs) + 1}"
            ref = Reference(
                ref_id=ref_id, title=title, source=source, kind=kind,
                url=url, tags=tags or [], notes=notes, payload=payload or {},
            )
            self._refs[ref_id] = ref
            return ref

    def tag_reference(self, ref_id: str, tag: str) -> bool:
        with self._lock:
            ref = self._refs.get(ref_id)
            if ref is None:
                return False
            if tag not in ref.tags:
                ref.tags.append(tag)
            return True

    # ── Search ───────────────────────────────────────────────
    def search(self, term: str = "", kind: str = "", tag: str = "",
               limit: int = 20) -> List[Reference]:
        term = term.lower()
        with self._lock:
            out = []
            for r in self._refs.values():
                if kind and r.kind != kind:
                    continue
                if tag and tag not in r.tags:
                    continue
                if term:
                    hay = (r.title + " " + r.notes + " " + json.dumps(r.payload,
                                                                      default=str)).lower()
                    if term not in hay:
                        continue
                out.append(r)
                if len(out) >= limit:
                    break
            return out

    # ── Export ───────────────────────────────────────────────
    def export_json(self, path: Optional[Path] = None) -> dict:
        p = path or self._path
        if p is None:
            return {"ok": False, "message": "No path configured"}
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps([r.__dict__ for r in self._refs.values()],
                                ensure_ascii=False, indent=1), encoding="utf-8")
        return {"ok": True, "path": str(p), "count": len(self._refs)}

    def export_bibtex(self, path: Optional[Path] = None) -> dict:
        p = path or (self._path.parent / "references.bib") if self._path else None
        if p is None:
            return {"ok": False, "message": "No path configured"}
        lines = []
        for r in self._refs.values():
            lines.append(f"@misc{{{r.ref_id},")
            lines.append(f"  title = {{{r.title}}},")
            lines.append(f"  howpublished = {{{r.url}}},")
            lines.append(f"  note = {{{r.notes}}},")
            lines.append("}")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("\n".join(lines), encoding="utf-8")
        return {"ok": True, "path": str(p), "count": len(self._refs)}

    def load(self, path: Optional[Path] = None) -> bool:
        p = path or self._path
        if p is None or not p.exists():
            return False
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            return False
        with self._lock:
            self._refs = {}
            for item in data:
                ref = Reference(**{k: v for k, v in item.items()
                                   if k in Reference.__dataclass_fields__})
                self._refs[ref.ref_id] = ref
        return True

    # ── IPP interface ────────────────────────────────────────
    def compute(self, inp: IPPInput) -> IPPOutput:
        op = inp.meta.get("op", "search")
        payload = inp.payload or {}
        if op == "add":
            r = self.add_reference(**payload)
            return IPPOutput(payload={"ref_id": r.ref_id})
        if op == "search":
            return IPPOutput(payload=[r.__dict__ for r in self.search(**payload)])
        if op == "export":
            return IPPOutput(payload=self.export_json(**payload))
        return IPPOutput.fail(f"Unknown RP op: {op}")

    def status(self) -> dict:
        return {"count": len(self._refs), "path": str(self._path) if self._path else None}


# ── Singleton (lazy) ────────────────────────────────────────────
_ref_mgr: Optional[ReferenceManager] = None
_ref_lock = threading.Lock()


def get_reference_manager(path: Optional[Path] = None) -> ReferenceManager:
    global _ref_mgr
    with _ref_lock:
        if _ref_mgr is None:
            _ref_mgr = ReferenceManager(path=path)
        return _ref_mgr
