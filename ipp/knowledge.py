"""
IPP — knowledge.py : KGP — Knowledge Graph Protocol
===================================================
A self-contained directed-graph IPP. Provides CRUD, BFS traversal,
full-text search, and JSON persistence (mirroring Codex Local's
KnowledgeGraphAPI).

Used by the platform to store attacker relations, finding
correlations, and cross-tier facts:

    attacker (85.203.45.37) ──attacked──▶ host (MSI)
        │
        ├──uses──▶ technique (T1110 Brute Force)
        └──resolved_to──▶ domain (evil.example.com)

Every graph operation is itself an IPP → graph queries can be composed
with agent and tool IPPs.
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from .protocol import IPP, IPPInput, IPPOutput


@dataclass
class KGNode:
    node_id: str
    kind: str = "entity"                    # attacker | host | domain | technique | finding
    label: str = ""
    properties: Dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=lambda: datetime.now().isoformat(timespec="seconds"))
    updated_at: str = field(default_factory=lambda: datetime.now().isoformat(timespec="seconds"))


@dataclass
class KGEdge:
    edge_id: str
    source_id: str
    target_id: str
    relation: str = "related"               # attacked | uses | resolved_to | flagged_by ...
    properties: Dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=lambda: datetime.now().isoformat(timespec="seconds"))


@dataclass
class KGQueryResult:
    nodes: List[KGNode] = field(default_factory=list)
    edges: List[KGEdge] = field(default_factory=list)
    path: List[str] = field(default_factory=list)
    ok: bool = True
    message: str = ""


class KnowledgeGraphAPI(IPP):
    """Directed adjacency-list graph with BFS traversal + JSON persistence.

    Storage layout (Codex Local): _nodes, _edges, _adjacency.
    """

    name = "kgp"

    def __init__(self, path: Optional[Path] = None):
        self._nodes: Dict[str, KGNode] = {}
        self._edges: Dict[str, KGEdge] = {}
        self._adjacency: Dict[str, List[str]] = {}
        self._lock = threading.RLock()
        self._path = path
        if path is not None and path.exists():
            self.load(path)

    # ── CRUD ─────────────────────────────────────────────────
    def add_node(self, node_id: str, kind: str = "entity", label: str = "",
                 properties: Optional[Dict] = None) -> KGNode:
        with self._lock:
            if node_id in self._nodes:
                node = self._nodes[node_id]
                node.kind = kind
                node.label = label or node.label
                node.properties.update(properties or {})
                node.updated_at = datetime.now().isoformat(timespec="seconds")
                return node
            node = KGNode(node_id, kind, label, properties or {})
            self._nodes[node_id] = node
            self._adjacency.setdefault(node_id, [])
            return node

    def add_edge(self, source_id: str, target_id: str, relation: str = "related",
                 properties: Optional[Dict] = None) -> KGEdge:
        with self._lock:
            # ensure endpoints exist
            self.add_node(source_id)
            self.add_node(target_id)
            edge = KGEdge(
                edge_id=f"{source_id}--{relation}--{target_id}",
                source_id=source_id, target_id=target_id,
                relation=relation, properties=properties or {},
            )
            self._edges[edge.edge_id] = edge
            self._adjacency.setdefault(source_id, []).append(edge.edge_id)
            self._adjacency.setdefault(target_id, []).append(edge.edge_id)
            return edge

    def get_node(self, node_id: str) -> Optional[KGNode]:
        return self._nodes.get(node_id)

    def delete_node(self, node_id: str) -> bool:
        with self._lock:
            if node_id not in self._nodes:
                return False
            # remove incident edges
            for eid in list(self._adjacency.get(node_id, [])):
                self._edges.pop(eid, None)
            self._adjacency.pop(node_id, None)
            # remove edges referencing it from other adjacency lists
            for adj in self._adjacency.values():
                adj[:] = [eid for eid in adj if eid in self._edges]
            del self._nodes[node_id]
            return True

    # ── Query ────────────────────────────────────────────────
    def query(self, kind: Optional[str] = None,
              label_contains: str = "",
              property_filter: Optional[Dict] = None) -> List[KGNode]:
        with self._lock:
            out = []
            for n in self._nodes.values():
                if kind and n.kind != kind:
                    continue
                if label_contains and label_contains.lower() not in n.label.lower():
                    continue
                if property_filter:
                    matched = True
                    for k, v in property_filter.items():
                        if n.properties.get(k) != v:
                            matched = False
                            break
                    if not matched:
                        continue
                out.append(n)
            return out

    def traverse(self, start_id: str, max_depth: int = 3,
                 relation_filter: Optional[str] = None) -> KGQueryResult:
        """BFS traversal, O(V+E)."""
        with self._lock:
            if start_id not in self._nodes:
                return KGQueryResult(ok=False, message=f"Unknown node: {start_id}")
            visited = {start_id}
            current_level: List = [(start_id, None, 0)]
            collected_edges: List[str] = []
            for _ in range(max_depth):
                next_level: List = []
                for node_id, edge_id, depth in current_level:
                    for eid in self._adjacency.get(node_id, []):
                        edge = self._edges.get(eid)
                        if edge is None:
                            continue
                        if relation_filter and edge.relation != relation_filter:
                            continue
                        neighbor = edge.target_id if edge.source_id == node_id \
                                   else edge.source_id
                        collected_edges.append(eid)
                        if neighbor not in visited:
                            visited.add(neighbor)
                            next_level.append((neighbor, eid, depth + 1))
                if not next_level:
                    break
                current_level = next_level
            nodes = [self._nodes[nid] for nid in visited]
            edges = [self._edges[eid] for eid in dict.fromkeys(collected_edges)]
            return KGQueryResult(
                nodes=nodes, edges=edges, path=list(visited), ok=True)

    # ── Full-text search over labels/properties ──────────────
    def search(self, term: str, limit: int = 20) -> List[KGNode]:
        term = term.lower()
        with self._lock:
            out = []
            for n in self._nodes.values():
                hay = (n.label + " " + n.node_id + " " +
                       json.dumps(n.properties, default=str)).lower()
                if term in hay:
                    out.append(n)
                    if len(out) >= limit:
                        break
            return out

    # ── IPP interface ────────────────────────────────────────
    def compute(self, inp: IPPInput) -> IPPOutput:
        op = inp.meta.get("op", "query")
        payload = inp.payload or {}
        if op == "add_node":
            n = self.add_node(**payload)
            return IPPOutput(payload={"node": n.node_id})
        if op == "add_edge":
            e = self.add_edge(**payload)
            return IPPOutput(payload={"edge": e.edge_id})
        if op == "traverse":
            r = self.traverse(**payload)
            return IPPOutput(ok=r.ok, payload={
                "nodes": [n.node_id for n in r.nodes],
                "edges": [e.edge_id for e in r.edges],
            }, error=r.message if not r.ok else None)
        if op == "query":
            return IPPOutput(payload=[n.node_id for n in self.query(**payload)])
        if op == "search":
            return IPPOutput(payload=[n.node_id for n in self.search(**payload)])
        if op == "status":
            return IPPOutput(payload=self.status())
        return IPPOutput.fail(f"Unknown KG op: {op}")

    # ── Persistence ──────────────────────────────────────────
    def save(self, path: Optional[Path] = None) -> dict:
        p = path or self._path
        if p is None:
            return {"ok": False, "message": "No path configured"}
        p.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "nodes": [n.__dict__ for n in self._nodes.values()],
            "edges": [e.__dict__ for e in self._edges.values()],
        }
        p.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
        return {"ok": True, "path": str(p), "nodes": len(data["nodes"]),
                "edges": len(data["edges"])}

    def load(self, path: Optional[Path] = None) -> bool:
        p = path or self._path
        if p is None or not p.exists():
            return False
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            return False
        with self._lock:
            self._nodes = {n["node_id"]: KGNode(**{k: v for k, v in n.items()
                                                    if k in KGNode.__dataclass_fields__})
                           for n in data.get("nodes", [])}
            self._edges = {e["edge_id"]: KGEdge(**{k: v for k, v in e.items()
                                                    if k in KGEdge.__dataclass_fields__})
                           for e in data.get("edges", [])}
            self._adjacency = {nid: [] for nid in self._nodes}
            for eid, e in self._edges.items():
                self._adjacency.setdefault(e.source_id, []).append(eid)
                self._adjacency.setdefault(e.target_id, []).append(eid)
        return True

    def status(self) -> dict:
        return {"nodes": len(self._nodes), "edges": len(self._edges),
                "path": str(self._path) if self._path else None}


# ── Singleton (lazy) ────────────────────────────────────────────
_kg: Optional[KnowledgeGraphAPI] = None
_kg_lock = threading.Lock()


def get_knowledge_graph(path: Optional[Path] = None) -> KnowledgeGraphAPI:
    """Return the shared platform knowledge graph (lazy singleton)."""
    global _kg
    with _kg_lock:
        if _kg is None:
            _kg = KnowledgeGraphAPI(path=path)
        return _kg
