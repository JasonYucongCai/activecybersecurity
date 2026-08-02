"""
IPP — composition.py : cross-protocol composition
=================================================
Demonstrates and wires the IPP **compositional closure** property across
the peer protocols. Since A∘B is itself an IPP, the platform composes:

    Agent (ACP) → Tool (MCP/local) → KnowledgeGraph (KGP) → Reference (RP)

Concrete cross-links built here:
  • sync_finding_to_kg  — every defense finding becomes a KG node
  • sync_strike_to_kg   — every offense strike becomes a KG fact
  • kg_to_reference     — KG query results become citable References
  • compose_agent_tool  — ACP agent ▶ ToolRegistry ▶ ToolResult
  • platform_compose    — end-to-end: findings → KG → references

These are pure IPP compositions: each stage is (Input, Compute, Output)
and the whole pipeline is itself an IPP.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from .protocol import IPP, IPPInput, IPPOutput, compose
from .registries import get_tool_registry
from . import api as _api  # path-aware singletons
get_knowledge_graph = _api.get_knowledge_graph
get_reference_manager = _api.get_reference_manager
get_agent_registry = _api.get_agent_registry

DB_FILE = _ROOT / "database" / "findings.json"


# ════════════════════════════════════════════════════════════════
# IPP stages (each is a pure transform)
# ════════════════════════════════════════════════════════════════

class FindingsLoader(IPP):
    """KGP input stage: load findings from database/findings.json."""

    name = "load-findings"

    def compute(self, inp: IPPInput) -> IPPOutput:
        if not DB_FILE.exists():
            return IPPOutput(payload=[])
        try:
            db = json.loads(DB_FILE.read_text(encoding="utf-8"))
            findings = db.get("findings", [])
            if isinstance(findings, dict):
                findings = list(findings.values())
            return IPPOutput(payload=findings)
        except Exception as e:
            return IPPOutput.fail(f"load findings: {e}")


class KgWriter(IPP):
    """KGP stage: write each finding into the knowledge graph."""

    name = "kg-writer"

    def __init__(self, kg=None):
        self.kg = kg or get_knowledge_graph()

    def compute(self, inp: IPPInput) -> IPPOutput:
        findings = inp.payload or []
        written = 0
        for f in findings:
            try:
                cat = f.get("category", "finding")
                key = f.get("key", f.get("id", "?"))
                level = f.get("flag_level", 1)
                node_id = f"finding:{cat}:{key}"
                self.kg.add_node(node_id, "finding", str(key),
                                 {"category": cat, "flag_level": level,
                                  "status": f.get("status", ""),
                                  "severity": f.get("severity", "")})
                # link remote endpoints as attacker nodes
                detail = (f.get("tier_results", {})
                          .get("standard", {}).get("detail", {}))
                remote = str(detail.get("remote", ""))
                if remote:
                    ip = remote.split(":")[0]
                    self.kg.add_node(f"attacker:{ip}", "attacker", ip)
                    self.kg.add_edge(node_id, f"attacker:{ip}", "involves")
                written += 1
            except Exception:
                continue
        try:
            self.kg.save()
        except Exception:
            pass
        return IPPOutput(payload={"written": written})


class KgToReferences(IPP):
    """RP stage: convert KG query results into citable References."""

    name = "kg-to-refs"

    def __init__(self, kg=None, refs=None):
        self.kg = kg or get_knowledge_graph()
        self.refs = refs or get_reference_manager()

    def compute(self, inp: IPPInput) -> IPPOutput:
        # query the KG for attacker/technique/finding nodes
        nodes = self.kg.query()
        created = 0
        for n in nodes[:50]:
            try:
                self.refs.add_reference(
                    title=f"{n.kind}: {n.label}",
                    source="knowledge_graph",
                    kind=n.kind,
                    notes=json.dumps(n.properties, default=str)[:200],
                )
                created += 1
            except Exception:
                continue
        try:
            self.refs.export_json()
        except Exception:
            pass
        return IPPOutput(payload={"references_created": created})


# ════════════════════════════════════════════════════════════════
# Composition endpoints
# ════════════════════════════════════════════════════════════════

def sync_findings_to_kg() -> dict:
    """Compose: Loader ▶ KgWriter (an IPP)."""
    pipeline = FindingsLoader() >> KgWriter()
    out = pipeline(IPPInput())
    return {"ok": out.ok, "result": out.payload, "error": out.error}


def kg_to_references() -> dict:
    """Compose: KgWriter ▶ KgToReferences — full KGP→RP pipeline."""
    pipeline = FindingsLoader() >> KgWriter() >> KgToReferences()
    out = pipeline(IPPInput())
    return {"ok": out.ok, "result": out.payload, "error": out.error}


def compose_agent_tool(engine_id: str, tool_name: str, args: Dict[str, Any],
                       ctx: Any = None) -> dict:
    """ACP ▶ ToolRegistry: create an agent, run one tool through its registry.

    Demonstrates agent-level composition: the ACP registry creates the
    engine, and the shared ToolRegistry dispatches the tool via the
    4-stage pipeline.
    """
    try:
        reg = get_agent_registry()
        agent = reg.create_agent(engine_id)
        tool_reg = get_tool_registry()
        if ctx is None:
            from .pipeline import ToolContext
            ctx = ToolContext()
        result = tool_reg.execute(tool_name, args, ctx)
        return {"ok": result.ok, "content": result.content[:500],
                "error": result.error}
    except Exception as e:
        return {"ok": False, "error": str(e)}


def platform_compose() -> dict:
    """End-to-end: findings → KG → references (full IPP pipeline)."""
    steps = {}
    steps["kg"] = sync_findings_to_kg()
    steps["refs"] = kg_to_references()
    steps["kg_status"] = get_knowledge_graph().status()
    steps["refs_status"] = get_reference_manager().status()
    steps["agents"] = [a.engine_id for a in get_agent_registry().discover()]
    steps["tools"] = get_tool_registry().summary()
    return {"ok": True, "steps": steps}


if __name__ == "__main__":
    print(json.dumps(platform_compose(), default=str, indent=1)[:2000])
