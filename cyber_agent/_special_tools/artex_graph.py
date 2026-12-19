"""ARTEX-style dual-graph store (special tool).

Replicates the ARTEX data model without Postgres/Docker:

- **Asset graph** (what exists): ``root_domain / subdomain / ip / service /
  app / endpoint`` nodes with program-computed parent-child relationships and
  deduplication keys. Agents submit raw observations only.
- **Exploration graph** (what was tried, what it produced, and why):
  ``goal / intent / fact / finding / hint`` nodes connected by
  ``spawns / derived_from / yields / proves`` edges.
- **Anchors**: ``node_id -> [asset_id, ...]`` tie intents, facts, findings and
  hints to concrete assets, powering asset test coverage.
- **Durable todolist**: per-task ordered attack chain retained across planner
  wake-ups. A step is dispatched only when its prerequisites are satisfied by
  facts/findings/assets in the graph.
- **Worker traces**: per-worker execution traces. Observations that never
  became formal facts stay searchable by other workers through
  ``search_all_worker_traces`` / ``list_worker_traces`` / ``get_worker_trace``.

The store is thread-safe, event-emitting (any graph change wakes subscribers),
JSON-serialisable, and persists atomically to a local file when configured.
"""

from __future__ import annotations

import copy
import json
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

ASSET_TYPES: tuple[str, ...] = (
    "root_domain",
    "subdomain",
    "ip",
    "service",
    "app",
    "endpoint",
)

EXPLORATION_NODE_TYPES: tuple[str, ...] = (
    "goal",
    "intent",
    "fact",
    "finding",
    "hint",
)

EDGE_RELATIONS: tuple[str, ...] = ("spawns", "derived_from", "yields", "proves")

INTENT_STATUSES: tuple[str, ...] = (
    "pending",
    "claimed",
    "done",
    "failed",
    "blocked",
)

FINDING_SEVERITIES: tuple[str, ...] = ("info", "low", "medium", "high", "critical")
FINDING_VERIFICATION: tuple[str, ...] = (
    "unverified",
    "verified",
    "rejected",
    "cannot_confirm",
)

SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

MAX_ACTIVITY_ITEMS = 400
MAX_TRACE_OBSERVATION_CHARS = 8000
MAX_SNIPPET_CHARS = 480

_EVENT_SUBSCRIBER = Callable[[str, dict[str, Any]], None]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _id_number(identifier: str) -> int:
    match = re.search(r"(\d+)$", str(identifier))
    return int(match.group(1)) if match else 0


def _id_sort_key(identifier: str) -> tuple[int, str]:
    return (_id_number(identifier), str(identifier))


def _norm(value: Any) -> str:
    return re.sub(r"\s+", " ", str(value or "").strip())


def _clip(text: Any, limit: int) -> str:
    value = str(text or "")
    if len(value) <= limit:
        return value
    return value[:limit] + f"\n... [truncated {len(value) - limit} chars]"


def _normalize_prereq(prerequisite: Any) -> dict[str, Any]:
    if isinstance(prerequisite, dict):
        item = dict(prerequisite)
        if "type" not in item and "kind" not in item:
            for key in (
                "fact_contains",
                "fact_id",
                "fact",
                "any_fact",
                "finding",
                "finding_exists",
                "asset_type",
                "intent_done",
                "step_done",
                "goal_proven",
                "all",
                "any",
            ):
                if key in item:
                    item["type"] = key
                    if key in ("fact_contains", "fact_id", "asset_type", "intent_done", "step_done", "goal_proven") and "value" not in item:
                        item["value"] = item[key]
                    break
        return item
    return {"type": "fact_contains", "value": _norm(prerequisite)}


class ArtExGraphStore:
    """Thread-safe dual-graph store for one ARTEX task."""

    SCHEMA = "artex.graph.v1"

    def __init__(
        self,
        task_id: str,
        *,
        task: str = "",
        target: str = "",
        company: str = "default",
        path: str | Path | None = None,
    ) -> None:
        self.path: Path | None = Path(path) if path else None
        self._lock = threading.RLock()
        self._condition = threading.Condition(self._lock)
        self._subscribers: list[_EVENT_SUBSCRIBER] = []
        self.version = 0
        self.data: dict[str, Any] = {
            "schema": self.SCHEMA,
            "task": {
                "id": task_id,
                "name": task or f"ARTEX task for {target or 'target'}",
                "target": target,
                "company": company,
                "created_at": utc_now(),
                "status": "running",
            },
            "counters": {
                "goal": 0,
                "intent": 0,
                "fact": 0,
                "finding": 0,
                "hint": 0,
                "asset": 0,
                "edge": 0,
                "todo": 0,
                "trace": 0,
                "subagent_run": 0,
            },
            "exploration": {},
            "assets": {},
            "edges": [],
            "anchors": {},
            "todolist": [],
            "traces": {},
            "subagent_runs": [],
            "activity": [],
        }

    # ------------------------------------------------------------------ infra
    def subscribe(self, callback: _EVENT_SUBSCRIBER) -> None:
        with self._lock:
            if callback not in self._subscribers:
                self._subscribers.append(callback)

    def unsubscribe(self, callback: _EVENT_SUBSCRIBER) -> None:
        with self._lock:
            if callback in self._subscribers:
                self._subscribers.remove(callback)

    def _next_id(self, kind: str) -> str:
        counters = self.data["counters"]
        counters[kind] = int(counters.get(kind, 0)) + 1
        return f"{kind}-{counters[kind]}"

    def _emit(self, event: str, data: dict[str, Any] | None = None) -> None:
        payload = dict(data or {})
        payload.setdefault("ts", utc_now())
        self.version += 1
        payload["version"] = self.version
        self.data["activity"].append({"ts": payload["ts"], "event": event, "data": payload})
        if len(self.data["activity"]) > MAX_ACTIVITY_ITEMS:
            self.data["activity"] = self.data["activity"][-MAX_ACTIVITY_ITEMS:]
        callbacks = list(self._subscribers)
        self._condition.notify_all()
        for callback in callbacks:
            try:
                callback(event, payload)
            except Exception:  # noqa: BLE001 - subscriber errors must not break graph writes
                pass

    def wait_for_change(self, last_version: int | None = None, timeout: float = 1.0) -> bool:
        """Block until the graph version changes (event-driven wake-up)."""
        with self._condition:
            if last_version is not None and self.version != last_version:
                return True
            if last_version is None:
                return self._condition.wait(timeout)
            return self._condition.wait_for(lambda: self.version != last_version, timeout)

    # ------------------------------------------------------------ persistence
    def to_dict(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self.data)

    snapshot = to_dict

    def save(self, path: str | Path | None = None) -> Path | None:
        target = Path(path) if path else self.path
        if target is None:
            return None
        with self._lock:
            payload = json.dumps(self.data, indent=2, ensure_ascii=False)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(target.suffix + ".tmp")
        tmp.write_text(payload, encoding="utf-8")
        tmp.replace(target)
        return target

    @classmethod
    def from_dict(cls, payload: dict[str, Any], *, path: str | Path | None = None) -> "ArtExGraphStore":
        task = payload.get("task") or {}
        store = cls(
            task_id=str(task.get("id") or "task"),
            task=str(task.get("name") or ""),
            target=str(task.get("target") or ""),
            company=str(task.get("company") or "default"),
            path=path,
        )
        merged = copy.deepcopy(payload)
        store.data.update(merged)
        store.data.setdefault("schema", cls.SCHEMA)
        store.data.setdefault("task", task)
        store.data.setdefault("counters", {})
        for kind in ("goal", "intent", "fact", "finding", "hint", "asset", "edge", "todo", "trace", "subagent_run"):
            store.data["counters"].setdefault(kind, 0)
        store.data.setdefault("exploration", {})
        store.data.setdefault("assets", {})
        store.data.setdefault("edges", [])
        store.data.setdefault("anchors", {})
        store.data.setdefault("todolist", [])
        store.data.setdefault("traces", {})
        store.data.setdefault("subagent_runs", [])
        store.data.setdefault("activity", [])
        return store

    @classmethod
    def load(cls, path: str | Path) -> "ArtExGraphStore":
        file_path = Path(path)
        payload = json.loads(file_path.read_text(encoding="utf-8"))
        return cls.from_dict(payload, path=file_path)

    # ----------------------------------------------------------------- assets
    def _asset_key(self, asset_type: str, value: str, parent: dict[str, Any] | None) -> str:
        normalized = _norm(value).lower()
        if parent is None:
            return f"{asset_type}:{normalized}"
        return f"{asset_type}:{parent['key']}/{normalized}"

    def add_asset(
        self,
        asset_type: str,
        value: str,
        *,
        parent_id: str | None = None,
        metadata: dict[str, Any] | None = None,
        discovered_by: str | None = None,
    ) -> dict[str, Any]:
        """Add an asset node; deduplicates by program-computed key.

        Returns the stored asset dict with an extra ``created`` flag.
        """
        asset_type = _norm(asset_type).lower()
        if asset_type not in ASSET_TYPES:
            raise ValueError(f"asset_type must be one of {', '.join(ASSET_TYPES)}")
        value = _norm(value)
        if not value:
            raise ValueError("asset value is empty")
        with self._lock:
            parent = self.data["assets"].get(parent_id) if parent_id else None
            if parent_id and parent is None:
                raise ValueError(f"parent asset '{parent_id}' not found")
            key = self._asset_key(asset_type, value, parent)
            for existing in self.data["assets"].values():
                if existing.get("key") == key:
                    if metadata:
                        existing.setdefault("metadata", {}).update(metadata)
                    if discovered_by and not existing.get("discovered_by"):
                        existing["discovered_by"] = discovered_by
                    result = copy.deepcopy(existing)
                    result["created"] = False
                    return result
            asset_id = self._next_id("asset")
            asset = {
                "id": asset_id,
                "type": "asset",
                "asset_type": asset_type,
                "value": value,
                "label": value,
                "key": key,
                "parent_id": parent["id"] if parent else None,
                "parent_ids": [parent["id"]] if parent else [],
                "metadata": dict(metadata or {}),
                "discovered_by": discovered_by,
                "created_at": utc_now(),
            }
            self.data["assets"][asset_id] = asset
            self._emit(
                "asset_added",
                {
                    "asset_id": asset_id,
                    "asset_type": asset_type,
                    "value": value,
                    "parent_id": asset["parent_id"],
                    "discovered_by": discovered_by,
                },
            )
            result = copy.deepcopy(asset)
            result["created"] = True
            return result

    def get_asset(self, asset_id: str) -> dict[str, Any] | None:
        with self._lock:
            asset = self.data["assets"].get(asset_id)
            return copy.deepcopy(asset) if asset else None

    def list_assets(self, asset_type: str | None = None, search: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            query = _norm(search).lower()
            items: list[dict[str, Any]] = []
            for asset in self.data["assets"].values():
                if asset_type and asset.get("asset_type") != asset_type:
                    continue
                if query and query not in " ".join(
                    [str(asset.get("value", "")), str(asset.get("asset_type", "")), str(asset.get("metadata", ""))]
                ).lower():
                    continue
                items.append(copy.deepcopy(asset))
            items.sort(key=lambda item: _id_sort_key(item["id"]))
            return items

    def asset_coverage(self) -> list[dict[str, Any]]:
        """Coverage ledger: which assets are tested and which are not."""
        with self._lock:
            rows: list[dict[str, Any]] = []
            for asset in sorted(self.data["assets"].values(), key=lambda item: _id_sort_key(item["id"])):
                asset_id = asset["id"]
                linked_nodes = [
                    node_id
                    for node_id, asset_ids in self.data["anchors"].items()
                    if asset_id in asset_ids and node_id in self.data["exploration"]
                ]
                intents = [self.data["exploration"][nid] for nid in linked_nodes if self.data["exploration"][nid].get("type") == "intent"]
                facts = [self.data["exploration"][nid] for nid in linked_nodes if self.data["exploration"][nid].get("type") == "fact"]
                findings = [self.data["exploration"][nid] for nid in linked_nodes if self.data["exploration"][nid].get("type") == "finding"]
                hints = [self.data["exploration"][nid] for nid in linked_nodes if self.data["exploration"][nid].get("type") == "hint"]
                rows.append(
                    {
                        "asset_id": asset_id,
                        "asset_type": asset.get("asset_type"),
                        "value": asset.get("value"),
                        "tested": any(intent.get("status") == "done" for intent in intents),
                        "has_findings": bool(findings),
                        "intent_ids": [item["id"] for item in intents],
                        "fact_ids": [item["id"] for item in facts],
                        "finding_ids": [item["id"] for item in findings],
                        "hint_ids": [item["id"] for item in hints],
                    }
                )
            return rows

    # ------------------------------------------------------------- graph tools
    def add_edge(self, source: str, target: str, relation: str) -> dict[str, Any] | None:
        with self._lock:
            if source not in self.data["exploration"] or target not in self.data["exploration"]:
                return None
            if relation not in EDGE_RELATIONS:
                relation = "derived_from"
            for edge in self.data["edges"]:
                if edge["source"] == source and edge["target"] == target and edge["relation"] == relation:
                    return copy.deepcopy(edge)
            edge = {
                "id": self._next_id("edge"),
                "source": source,
                "target": target,
                "relation": relation,
                "created_at": utc_now(),
            }
            self.data["edges"].append(edge)
            self._emit("edge_added", {"edge_id": edge["id"], "source": source, "target": target, "relation": relation})
            return copy.deepcopy(edge)

    def link_anchors(self, node_id: str, asset_ids: list[str] | None) -> list[str]:
        """Tie an exploration node to concrete asset nodes."""
        with self._lock:
            if node_id not in self.data["exploration"]:
                raise ValueError(f"exploration node '{node_id}' not found")
            current = list(self.data["anchors"].get(node_id, []))
            known = self.data["assets"]
            changed = False
            for asset_id in asset_ids or []:
                if asset_id and asset_id in known and asset_id not in current:
                    current.append(asset_id)
                    changed = True
            self.data["anchors"][node_id] = current
            if changed:
                self._emit("anchors_linked", {"node_id": node_id, "asset_ids": list(current)})
            return list(current)

    def anchors_for(self, node_id: str) -> list[str]:
        with self._lock:
            return list(self.data["anchors"].get(node_id, []))

    # ------------------------------------------------------------------ goals
    def add_goal(
        self,
        title: str,
        *,
        description: str = "",
        criteria: list[str] | None = None,
        parent_goal_id: str | None = None,
    ) -> dict[str, Any]:
        title = _norm(title)
        if not title:
            raise ValueError("goal title is empty")
        with self._lock:
            for goal in self.data["exploration"].values():
                if goal.get("type") == "goal" and goal.get("title", "").lower() == title.lower():
                    result = copy.deepcopy(goal)
                    result["deduplicated"] = True
                    return result
            goal_id = self._next_id("goal")
            goal = {
                "id": goal_id,
                "type": "goal",
                "title": title,
                "description": _norm(description),
                "criteria": [str(item) for item in (criteria or [])],
                "status": "open",
                "parent_goal_id": parent_goal_id if parent_goal_id in self.data["exploration"] else None,
                "proof_evidence": "",
                "proven_by": None,
                "proven_at": None,
                "created_at": utc_now(),
                "updated_at": utc_now(),
            }
            self.data["exploration"][goal_id] = goal
            if goal["parent_goal_id"]:
                self.add_edge(goal["parent_goal_id"], goal_id, "spawns")
            self._emit("goal_added", {"goal_id": goal_id, "title": title})
            result = copy.deepcopy(goal)
            result["deduplicated"] = False
            return result

    def set_goals(self, goals: list[Any]) -> list[dict[str, Any]]:
        created: list[dict[str, Any]] = []
        for entry in goals or []:
            if isinstance(entry, str):
                created.append(self.add_goal(entry))
            elif isinstance(entry, dict):
                title = _norm(entry.get("title") or entry.get("name") or entry.get("goal") or "")
                if not title:
                    continue
                created.append(
                    self.add_goal(
                        title,
                        description=_norm(entry.get("description") or ""),
                        criteria=entry.get("criteria") if isinstance(entry.get("criteria"), list) else None,
                    )
                )
        return created

    def list_goals(self, status: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            goals = [copy.deepcopy(node) for node in self.data["exploration"].values() if node.get("type") == "goal"]
            if status:
                goals = [goal for goal in goals if goal.get("status") == status]
            goals.sort(key=lambda item: _id_sort_key(item["id"]))
            return goals

    def list_findings(self, verification_status: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            findings = [copy.deepcopy(node) for node in self.data["exploration"].values() if node.get("type") == "finding"]
            if verification_status:
                findings = [item for item in findings if item.get("verification_status") == verification_status]
            findings.sort(key=lambda item: _id_sort_key(item["id"]))
            return findings

    def list_facts(self) -> list[dict[str, Any]]:
        with self._lock:
            facts = [copy.deepcopy(node) for node in self.data["exploration"].values() if node.get("type") == "fact"]
            facts.sort(key=lambda item: _id_sort_key(item["id"]))
            return facts

    def list_hints(self) -> list[dict[str, Any]]:
        with self._lock:
            hints = [copy.deepcopy(node) for node in self.data["exploration"].values() if node.get("type") == "hint"]
            hints.sort(key=lambda item: _id_sort_key(item["id"]))
            return hints

    def prove_goal(
        self,
        goal_id: str | None = None,
        *,
        evidence: str = "",
        proven_by: str = "planner",
        evidence_node_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        """Mark a goal met; the last proven goal closes the task."""
        with self._lock:
            goal: dict[str, Any] | None = None
            if goal_id:
                node = self.data["exploration"].get(goal_id)
                if node and node.get("type") == "goal":
                    goal = node
                else:
                    raise ValueError(f"goal '{goal_id}' not found")
            else:
                open_goals = [
                    node
                    for node in self.data["exploration"].values()
                    if node.get("type") == "goal" and node.get("status") != "proven"
                ]
                if not open_goals:
                    raise ValueError("no open goal to prove")
                open_goals.sort(key=lambda item: _id_sort_key(item["id"]))
                goal = open_goals[0]
            already = goal.get("status") == "proven"
            goal["status"] = "proven"
            goal["proof_evidence"] = _norm(evidence)
            goal["proven_by"] = proven_by
            goal["proven_at"] = goal.get("proven_at") or utc_now()
            goal["updated_at"] = utc_now()
            for node_id in evidence_node_ids or []:
                if node_id in self.data["exploration"]:
                    self.add_edge(node_id, goal["id"], "proves")
            all_proven = self.all_goals_proven()
            if all_proven:
                self.data["task"]["status"] = "proven"
            self._emit(
                "goal_proven",
                {
                    "goal_id": goal["id"],
                    "title": goal.get("title"),
                    "proven_by": proven_by,
                    "already_proven": already,
                    "all_goals_proven": all_proven,
                    "evidence_node_ids": list(evidence_node_ids or []),
                },
            )
            return copy.deepcopy(goal)

    def all_goals_proven(self) -> bool:
        with self._lock:
            goals = [node for node in self.data["exploration"].values() if node.get("type") == "goal"]
            return bool(goals) and all(goal.get("status") == "proven" for goal in goals)

    # ---------------------------------------------------------------- intents
    def add_intent(
        self,
        title: str,
        *,
        goal_id: str | None = None,
        description: str = "",
        target: str | None = None,
        asset_ids: list[str] | None = None,
        priority: int = 100,
        phase: str = "general",
        todo_step_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        title = _norm(title)
        if not title:
            raise ValueError("intent title is empty")
        with self._lock:
            if goal_id:
                goal = self.data["exploration"].get(goal_id)
                if not goal or goal.get("type") != "goal":
                    goal_id = None
            if not goal_id:
                open_goals = [
                    node
                    for node in self.data["exploration"].values()
                    if node.get("type") == "goal" and node.get("status") != "proven"
                ]
                open_goals.sort(key=lambda item: _id_sort_key(item["id"]))
                if open_goals:
                    goal_id = open_goals[0]["id"]
                else:
                    goal = self.add_goal(f"Assess {target or self.data['task'].get('target') or 'authorized target'}")
                    goal_id = goal["id"]
            # Deduplicate identical live/done intents for the same goal.
            for node in self.data["exploration"].values():
                if (
                    node.get("type") == "intent"
                    and node.get("goal_id") == goal_id
                    and str(node.get("title", "")).strip().lower() == title.lower()
                    and node.get("status") in ("pending", "claimed", "done")
                ):
                    result = copy.deepcopy(node)
                    result["deduplicated"] = True
                    return result
            intent_id = self._next_id("intent")
            intent = {
                "id": intent_id,
                "type": "intent",
                "goal_id": goal_id,
                "title": title,
                "description": _norm(description),
                "target": _norm(target) or self.data["task"].get("target", ""),
                "status": "pending",
                "priority": int(priority),
                "phase": _norm(phase) or "general",
                "todo_step_id": todo_step_id,
                "metadata": dict(metadata or {}),
                "claimed_by": None,
                "claimed_at": None,
                "completed_at": None,
                "summary": "",
                "attempt": 0,
                "created_at": utc_now(),
                "updated_at": utc_now(),
            }
            self.data["exploration"][intent_id] = intent
            self.add_edge(goal_id, intent_id, "spawns")
            if asset_ids:
                self.link_anchors(intent_id, asset_ids)
            self._emit(
                "intent_added",
                {
                    "intent_id": intent_id,
                    "goal_id": goal_id,
                    "title": title,
                    "priority": intent["priority"],
                    "phase": intent["phase"],
                    "todo_step_id": todo_step_id,
                },
            )
            result = copy.deepcopy(intent)
            result["deduplicated"] = False
            return result

    def get_intent(self, intent_id: str) -> dict[str, Any] | None:
        with self._lock:
            node = self.data["exploration"].get(intent_id)
            if node and node.get("type") == "intent":
                return copy.deepcopy(node)
            return None

    def pending_intents(self) -> list[dict[str, Any]]:
        with self._lock:
            items = [
                copy.deepcopy(node)
                for node in self.data["exploration"].values()
                if node.get("type") == "intent" and node.get("status") == "pending"
            ]
            items.sort(key=lambda item: (int(item.get("priority", 100)), _id_sort_key(item["id"])))
            return items

    def list_intents(self, status: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            items = [copy.deepcopy(node) for node in self.data["exploration"].values() if node.get("type") == "intent"]
            if status:
                items = [item for item in items if item.get("status") == status]
            items.sort(key=lambda item: _id_sort_key(item["id"]))
            return items

    def claim_intent(self, worker_id: str, intent_id: str | None = None) -> dict[str, Any] | None:
        """Atomically claim one pending intent for a worker."""
        with self._lock:
            target: dict[str, Any] | None = None
            if intent_id:
                node = self.data["exploration"].get(intent_id)
                if node and node.get("type") == "intent" and node.get("status") == "pending":
                    target = node
            else:
                pending = self.pending_intents()
                if pending:
                    target = self.data["exploration"].get(pending[0]["id"])
            if target is None:
                return None
            target["status"] = "claimed"
            target["claimed_by"] = worker_id
            target["claimed_at"] = utc_now()
            target["updated_at"] = utc_now()
            target["attempt"] = int(target.get("attempt", 0)) + 1
            self._emit(
                "intent_claimed",
                {
                    "intent_id": target["id"],
                    "worker_id": worker_id,
                    "title": target.get("title"),
                    "attempt": target["attempt"],
                },
            )
            return copy.deepcopy(target)

    def complete_intent(self, intent_id: str, status: str = "done", summary: str = "") -> dict[str, Any]:
        status = _norm(status).lower()
        if status not in ("done", "failed", "blocked"):
            raise ValueError("intent status must be done, failed or blocked")
        with self._lock:
            node = self.data["exploration"].get(intent_id)
            if not node or node.get("type") != "intent":
                raise ValueError(f"intent '{intent_id}' not found")
            node["status"] = status
            node["summary"] = _norm(summary)[:2000]
            node["completed_at"] = utc_now()
            node["updated_at"] = utc_now()
            for step in self.data["todolist"]:
                if step.get("intent_id") == intent_id:
                    step["status"] = "done" if status == "done" else "failed"
                    step["updated_at"] = utc_now()
            self._emit(
                "intent_completed",
                {"intent_id": intent_id, "status": status, "summary": node["summary"][:300]},
            )
            return copy.deepcopy(node)

    # ------------------------------------------------- facts / findings / hints
    def add_fact(
        self,
        content: str,
        *,
        source_intent_id: str | None = None,
        source_node_id: str | None = None,
        asset_ids: list[str] | None = None,
        confidence: str = "medium",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        content = _norm(content)
        if not content:
            raise ValueError("fact content is empty")
        with self._lock:
            if source_intent_id and source_intent_id not in self.data["exploration"]:
                source_intent_id = None
            fact_id = self._next_id("fact")
            fact = {
                "id": fact_id,
                "type": "fact",
                "content": content,
                "source_intent_id": source_intent_id,
                "source_node_id": source_node_id,
                "confidence": _norm(confidence).lower() or "medium",
                "metadata": dict(metadata or {}),
                "created_at": utc_now(),
            }
            self.data["exploration"][fact_id] = fact
            if source_intent_id:
                self.add_edge(source_intent_id, fact_id, "yields")
                self.add_edge(fact_id, source_intent_id, "derived_from")
            if source_node_id and source_node_id != source_intent_id and source_node_id in self.data["exploration"]:
                self.add_edge(source_node_id, fact_id, "yields")
            anchors = self._resolve_anchors(asset_ids, source_intent_id, source_node_id)
            self.data["anchors"][fact_id] = anchors
            self._emit("fact_added", {"fact_id": fact_id, "content": content[:240], "source_intent_id": source_intent_id})
            return copy.deepcopy(fact)

    def add_finding(
        self,
        title: str,
        *,
        severity: str = "medium",
        description: str = "",
        evidence: str = "",
        source_intent_id: str | None = None,
        source_node_id: str | None = None,
        asset_ids: list[str] | None = None,
        verification_status: str = "unverified",
        verification_note: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        title = _norm(title)
        if not title:
            raise ValueError("finding title is empty")
        severity = _norm(severity).lower()
        if severity not in FINDING_SEVERITIES:
            severity = "medium"
        verification_status = _norm(verification_status).lower()
        if verification_status not in FINDING_VERIFICATION:
            verification_status = "unverified"
        with self._lock:
            if source_intent_id and source_intent_id not in self.data["exploration"]:
                source_intent_id = None
            finding_id = self._next_id("finding")
            finding = {
                "id": finding_id,
                "type": "finding",
                "title": title,
                "severity": severity,
                "description": _norm(description),
                "evidence": _norm(evidence),
                "source_intent_id": source_intent_id,
                "source_node_id": source_node_id,
                "verification_status": verification_status,
                "verification_note": _norm(verification_note),
                "metadata": dict(metadata or {}),
                "created_at": utc_now(),
                "updated_at": utc_now(),
            }
            self.data["exploration"][finding_id] = finding
            if source_intent_id:
                self.add_edge(source_intent_id, finding_id, "yields")
                self.add_edge(finding_id, source_intent_id, "derived_from")
            if source_node_id and source_node_id != source_intent_id and source_node_id in self.data["exploration"]:
                self.add_edge(source_node_id, finding_id, "yields")
            anchors = self._resolve_anchors(asset_ids, source_intent_id, source_node_id)
            self.data["anchors"][finding_id] = anchors
            self._emit(
                "finding_added",
                {
                    "finding_id": finding_id,
                    "title": title,
                    "severity": severity,
                    "verification_status": verification_status,
                    "source_intent_id": source_intent_id,
                },
            )
            return copy.deepcopy(finding)

    def update_finding(self, finding_id: str, **fields: Any) -> dict[str, Any]:
        allowed = {
            "title",
            "severity",
            "description",
            "evidence",
            "verification_status",
            "verification_note",
        }
        with self._lock:
            node = self.data["exploration"].get(finding_id)
            if not node or node.get("type") != "finding":
                raise ValueError(f"finding '{finding_id}' not found")
            changed: dict[str, Any] = {}
            for key, value in fields.items():
                if key not in allowed or value is None:
                    continue
                if key == "severity":
                    value = _norm(value).lower()
                    if value not in FINDING_SEVERITIES:
                        raise ValueError(f"severity must be one of {', '.join(FINDING_SEVERITIES)}")
                elif key == "verification_status":
                    value = _norm(value).lower()
                    if value not in FINDING_VERIFICATION:
                        raise ValueError(f"verification_status must be one of {', '.join(FINDING_VERIFICATION)}")
                else:
                    value = _norm(value)
                if node.get(key) != value:
                    node[key] = value
                    changed[key] = value
            if changed:
                node["updated_at"] = utc_now()
                self._emit("finding_updated", {"finding_id": finding_id, "changes": changed})
            return copy.deepcopy(node)

    def add_hint(
        self,
        content: str,
        *,
        source_intent_id: str | None = None,
        source_node_id: str | None = None,
        asset_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        content = _norm(content)
        if not content:
            raise ValueError("hint content is empty")
        with self._lock:
            if source_intent_id and source_intent_id not in self.data["exploration"]:
                source_intent_id = None
            hint_id = self._next_id("hint")
            hint = {
                "id": hint_id,
                "type": "hint",
                "content": content,
                "source_intent_id": source_intent_id,
                "source_node_id": source_node_id,
                "created_at": utc_now(),
            }
            self.data["exploration"][hint_id] = hint
            if source_intent_id:
                self.add_edge(source_intent_id, hint_id, "yields")
                self.add_edge(hint_id, source_intent_id, "derived_from")
            if source_node_id and source_node_id != source_intent_id and source_node_id in self.data["exploration"]:
                self.add_edge(source_node_id, hint_id, "yields")
            self.data["anchors"][hint_id] = self._resolve_anchors(asset_ids, source_intent_id, source_node_id)
            self._emit("hint_added", {"hint_id": hint_id, "content": content[:240]})
            return copy.deepcopy(hint)

    def _resolve_anchors(
        self,
        asset_ids: list[str] | None,
        source_intent_id: str | None,
        source_node_id: str | None,
    ) -> list[str]:
        known = self.data["assets"]
        resolved: list[str] = []
        for asset_id in asset_ids or []:
            if asset_id in known and asset_id not in resolved:
                resolved.append(asset_id)
        if resolved:
            return resolved
        # Inherit anchors from the source intent or source node when not given.
        for origin in (source_intent_id, source_node_id):
            if origin and origin in self.data["anchors"]:
                inherited = [aid for aid in self.data["anchors"][origin] if aid in known]
                if inherited:
                    return inherited
        return resolved

    # -------------------------------------------------------------- todolist
    def record_todolist(self, steps: list[Any], *, replace: bool = False) -> list[dict[str, Any]]:
        """Record a durable ordered attack chain once; retains state across wake-ups."""
        with self._lock:
            if replace:
                self.data["todolist"] = []
                self._emit("todolist_replaced", {})
            all_steps = self.data["todolist"]
            by_title = {str(step.get("title", "")).strip().lower(): step for step in all_steps}
            created: list[str] = []
            for raw in steps or []:
                if isinstance(raw, str):
                    entry: dict[str, Any] = {"title": _norm(raw)}
                elif isinstance(raw, dict):
                    entry = dict(raw)
                else:
                    continue
                title = _norm(entry.get("title") or entry.get("step") or entry.get("name") or "")
                if not title:
                    continue
                key = title.lower()
                existing = by_title.get(key)
                if existing is not None:
                    # The chain is recorded once: preserve existing status/intent and
                    # only fill in missing descriptive metadata.
                    if not existing.get("description") and entry.get("description"):
                        existing["description"] = _norm(entry.get("description"))
                    if not existing.get("phase") and entry.get("phase"):
                        existing["phase"] = _norm(entry.get("phase"))
                    continue
                step_id = self._next_id("todo")
                prereqs = entry.get("prerequisites") or entry.get("requires") or []
                if not isinstance(prereqs, list):
                    prereqs = [prereqs]
                step = {
                    "id": step_id,
                    "order": len(all_steps) + 1,
                    "title": title,
                    "description": _norm(entry.get("description")),
                    "target": _norm(entry.get("target")),
                    "phase": _norm(entry.get("phase")) or "general",
                    "prerequisites": [_normalize_prereq(item) for item in prereqs],
                    "status": "pending",
                    "intent_id": None,
                    "created_at": utc_now(),
                    "updated_at": utc_now(),
                }
                all_steps.append(step)
                by_title[key] = step
                created.append(step_id)
            if created:
                self._emit("todolist_recorded", {"step_ids": created, "total": len(all_steps)})
            return copy.deepcopy(all_steps)

    def add_todo_step(
        self,
        title: str,
        *,
        description: str = "",
        prerequisites: list[Any] | None = None,
        target: str = "",
        phase: str = "general",
    ) -> dict[str, Any]:
        steps = self.record_todolist(
            [
                {
                    "title": title,
                    "description": description,
                    "prerequisites": prerequisites or [],
                    "target": target,
                    "phase": phase,
                }
            ]
        )
        for step in steps:
            if step.get("title", "").lower() == _norm(title).lower():
                return step
        raise RuntimeError("failed to add todolist step")

    def update_todo_step(self, step_id: str, **fields: Any) -> dict[str, Any]:
        allowed = {"status", "intent_id", "description", "prerequisites", "target", "phase"}
        with self._lock:
            for step in self.data["todolist"]:
                if step.get("id") == step_id:
                    for key, value in fields.items():
                        if key not in allowed or value is None:
                            continue
                        if key == "prerequisites":
                            value = [_normalize_prereq(item) for item in (value if isinstance(value, list) else [value])]
                        else:
                            value = _norm(value) if isinstance(value, str) else value
                        step[key] = value
                    step["updated_at"] = utc_now()
                    self._emit("todolist_updated", {"step_id": step_id, "status": step.get("status"), "intent_id": step.get("intent_id")})
                    return copy.deepcopy(step)
            raise ValueError(f"todolist step '{step_id}' not found")

    def todolist(self) -> list[dict[str, Any]]:
        with self._lock:
            steps = copy.deepcopy(self.data["todolist"])
            steps.sort(key=lambda item: (int(item.get("order", 0)), _id_sort_key(item["id"])))
            return steps

    def _prereq_satisfied(self, prerequisite: dict[str, Any]) -> bool:
        kind = str(prerequisite.get("type") or prerequisite.get("kind") or "").lower()
        value = prerequisite.get("value")
        exploration = self.data["exploration"]
        facts = [node for node in exploration.values() if node.get("type") == "fact"]
        findings = [node for node in exploration.values() if node.get("type") == "finding"]
        assets = list(self.data["assets"].values())
        intents = [node for node in exploration.values() if node.get("type") == "intent"]
        goals = [node for node in exploration.values() if node.get("type") == "goal"]
        if kind in ("all", "every"):
            children = prerequisite.get("prerequisites") or prerequisite.get("items") or []
            return bool(children) and all(self._prereq_satisfied(_normalize_prereq(child)) for child in children)
        if kind in ("any", "some"):
            children = prerequisite.get("prerequisites") or prerequisite.get("items") or []
            return any(self._prereq_satisfied(_normalize_prereq(child)) for child in children)
        if kind == "fact_contains":
            needle = _norm(value).lower()
            return any(needle in str(fact.get("content", "")).lower() for fact in facts)
        if kind in ("fact_id", "fact_exists"):
            return str(value) in exploration
        if kind in ("any_fact", "fact"):
            minimum = int(prerequisite.get("min", 1) or 1)
            if value:
                needle = _norm(value).lower()
                return sum(1 for fact in facts if needle in str(fact.get("content", "")).lower()) >= minimum
            return len(facts) >= minimum
        if kind in ("finding_exists", "finding", "any_finding"):
            minimum = int(prerequisite.get("min", 1) or 1)
            candidates = findings
            if prerequisite.get("verified") is True:
                candidates = [item for item in candidates if item.get("verification_status") == "verified"]
            minimum_severity = prerequisite.get("severity_min")
            if minimum_severity:
                floor = SEVERITY_RANK.get(str(minimum_severity).lower(), 0)
                candidates = [item for item in candidates if SEVERITY_RANK.get(str(item.get("severity", "info")), 0) >= floor]
            if value:
                needle = _norm(value).lower()
                candidates = [
                    item
                    for item in candidates
                    if needle in str(item.get("title", "")).lower() or needle in str(item.get("description", "")).lower()
                ]
            return len(candidates) >= minimum
        if kind == "asset_type":
            return any(asset.get("asset_type") == _norm(value).lower() for asset in assets)
        if kind == "intent_done":
            needle = _norm(value).lower()
            return any(
                intent.get("status") == "done"
                and (intent.get("id") == value or needle in str(intent.get("title", "")).lower())
                for intent in intents
            )
        if kind == "step_done":
            for step in self.data["todolist"]:
                if step.get("id") == value or str(step.get("title", "")).lower() == _norm(value).lower():
                    return step.get("status") == "done"
            return False
        if kind == "goal_proven":
            if value:
                return any(
                    goal.get("status") == "proven"
                    and (goal.get("id") == value or str(goal.get("title", "")).lower() == _norm(value).lower())
                    for goal in goals
                )
            return bool(goals) and all(goal.get("status") == "proven" for goal in goals)
        # Unknown prerequisite shapes are treated as satisfied to avoid deadlock.
        return True

    def is_todo_step_ready(self, step_id: str) -> bool:
        with self._lock:
            for step in self.data["todolist"]:
                if step.get("id") == step_id:
                    if step.get("status") != "pending":
                        return False
                    return all(self._prereq_satisfied(_normalize_prereq(item)) for item in step.get("prerequisites", []))
            return False

    def ready_todo_steps(self) -> list[dict[str, Any]]:
        """Return pending todolist steps whose prerequisites are satisfied by facts."""
        with self._lock:
            ready: list[dict[str, Any]] = []
            for step in sorted(self.data["todolist"], key=lambda item: (int(item.get("order", 0)), _id_sort_key(item["id"]))):
                if step.get("status") != "pending" or step.get("intent_id"):
                    continue
                prerequisites = step.get("prerequisites", [])
                if all(self._prereq_satisfied(_normalize_prereq(item)) for item in prerequisites):
                    ready.append(copy.deepcopy(step))
            return ready

    # ---------------------------------------------------------- worker traces
    def start_trace(
        self,
        worker_id: str,
        intent_id: str | None = None,
        *,
        kind: str = "worker",
        label: str = "",
        agent_id: str | None = None,
        node_id: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            trace_id = self._next_id("trace")
            trace = {
                "id": trace_id,
                "kind": kind,
                "worker_id": worker_id,
                "intent_id": intent_id,
                "agent_id": agent_id,
                "node_id": node_id,
                "label": _norm(label),
                "status": "running",
                "started_at": utc_now(),
                "finished_at": None,
                "steps": [],
                "observations": [],
                "summary": "",
            }
            self.data["traces"][trace_id] = trace
            self._emit(
                "trace_started",
                {"trace_id": trace_id, "worker_id": worker_id, "intent_id": intent_id, "kind": kind, "agent_id": agent_id},
            )
            return copy.deepcopy(trace)

    def append_trace_step(
        self,
        trace_id: str,
        kind: str,
        *,
        tool: str | None = None,
        arguments: dict[str, Any] | None = None,
        observation: str | None = None,
        content: str | None = None,
        node_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            trace = self.data["traces"].get(trace_id)
            if not trace:
                raise ValueError(f"trace '{trace_id}' not found")
            step_index = len(trace["steps"]) + 1
            step = {
                "index": step_index,
                "kind": kind,
                "tool": tool,
                "arguments": copy.deepcopy(arguments) if arguments else None,
                "observation": _clip(observation, MAX_TRACE_OBSERVATION_CHARS) if observation is not None else None,
                "content": _clip(content, MAX_TRACE_OBSERVATION_CHARS) if content is not None else None,
                "node_id": node_id,
                "metadata": dict(metadata or {}),
                "ts": utc_now(),
            }
            trace["steps"].append(step)
            searchable = _norm(" ".join(filter(None, [content, observation])))
            if searchable:
                trace["observations"].append(_clip(searchable, MAX_TRACE_OBSERVATION_CHARS))
                if len(trace["observations"]) > 200:
                    trace["observations"] = trace["observations"][-200:]
            self._emit(
                "trace_updated",
                {"trace_id": trace_id, "step_index": step_index, "kind": kind, "tool": tool, "node_id": node_id},
            )
            return copy.deepcopy(step)

    def finish_trace(self, trace_id: str, status: str = "completed", summary: str = "") -> dict[str, Any]:
        with self._lock:
            trace = self.data["traces"].get(trace_id)
            if not trace:
                raise ValueError(f"trace '{trace_id}' not found")
            trace["status"] = _norm(status) or "completed"
            trace["finished_at"] = utc_now()
            trace["summary"] = _norm(summary)[:2000]
            self._emit("trace_finished", {"trace_id": trace_id, "status": trace["status"], "summary": trace["summary"][:240]})
            return copy.deepcopy(trace)

    def list_worker_traces(
        self,
        *,
        intent_id: str | None = None,
        worker_id: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        with self._lock:
            traces = []
            for trace in self.data["traces"].values():
                if intent_id and trace.get("intent_id") != intent_id:
                    continue
                if worker_id and trace.get("worker_id") != worker_id:
                    continue
                traces.append(
                    {
                        "trace_id": trace["id"],
                        "kind": trace.get("kind"),
                        "worker_id": trace.get("worker_id"),
                        "intent_id": trace.get("intent_id"),
                        "agent_id": trace.get("agent_id"),
                        "node_id": trace.get("node_id"),
                        "label": trace.get("label"),
                        "status": trace.get("status"),
                        "started_at": trace.get("started_at"),
                        "finished_at": trace.get("finished_at"),
                        "steps": len(trace.get("steps", [])),
                        "observations": len(trace.get("observations", [])),
                        "summary": trace.get("summary", ""),
                    }
                )
            traces.sort(key=lambda item: _id_sort_key(item["trace_id"]))
            if limit:
                traces = traces[-int(limit):]
            return traces

    def get_worker_trace(self, trace_id: str) -> dict[str, Any]:
        with self._lock:
            trace = self.data["traces"].get(trace_id)
            if not trace:
                raise ValueError(f"trace '{trace_id}' not found")
            return copy.deepcopy(trace)

    def search_all_worker_traces(self, query: str, *, limit: int = 20) -> list[dict[str, Any]]:
        """Search every worker/subagent execution trace for reusable observations."""
        needle = _norm(query).lower()
        if not needle:
            return []
        tokens = [token for token in needle.split() if token]
        hits: list[dict[str, Any]] = []

        def locate(text: str) -> tuple[int, int] | None:
            lowered = text.lower()
            position = lowered.find(needle)
            if position >= 0:
                return 3, position
            if tokens and all(token in lowered for token in tokens):
                positions = [lowered.find(token) for token in tokens if lowered.find(token) >= 0]
                return 1, min(positions) if positions else 0
            return None

        def snippet(text: str, position: int) -> str:
            start = max(0, position - 80)
            end = min(len(text), start + MAX_SNIPPET_CHARS)
            prefix = "..." if start > 0 else ""
            suffix = "..." if end < len(text) else ""
            return prefix + text[start:end].replace("\n", " ") + suffix

        with self._lock:
            for trace in self.data["traces"].values():
                base = {
                    "trace_id": trace["id"],
                    "kind": trace.get("kind"),
                    "worker_id": trace.get("worker_id"),
                    "intent_id": trace.get("intent_id"),
                    "agent_id": trace.get("agent_id"),
                    "node_id": trace.get("node_id"),
                }
                summary_text = _norm(trace.get("summary", ""))
                located = locate(summary_text) if summary_text else None
                if located:
                    score, position = located
                    hits.append(
                        {
                            **base,
                            "step_index": None,
                            "step_kind": "summary",
                            "tool": None,
                            "content": _clip(summary_text, MAX_SNIPPET_CHARS),
                            "snippet": snippet(summary_text, position),
                            "score": score,
                            "ts": trace.get("finished_at") or trace.get("started_at"),
                        }
                    )
                for step in trace.get("steps", []):
                    parts = [
                        str(step.get("tool") or ""),
                        json.dumps(step.get("arguments") or {}, ensure_ascii=False),
                        str(step.get("observation") or ""),
                        str(step.get("content") or ""),
                    ]
                    text = _norm(" ".join(part for part in parts if part))
                    if not text:
                        continue
                    located = locate(text)
                    if not located:
                        continue
                    score, position = located
                    hits.append(
                        {
                            **base,
                            "step_index": step.get("index"),
                            "step_kind": step.get("kind"),
                            "tool": step.get("tool"),
                            "content": _clip(text, MAX_SNIPPET_CHARS),
                            "snippet": snippet(text, position),
                            "score": score,
                            "ts": step.get("ts"),
                        }
                    )
        hits.sort(key=lambda item: (-int(item.get("score", 0)), _id_sort_key(str(item.get("trace_id"))), int(item.get("step_index") or 0)))
        return hits[: max(1, int(limit))] if limit else hits

    # --------------------------------------------------------------- subagents
    def record_subagent_run(
        self,
        agent_id: str,
        node_id: str | None,
        *,
        task: str = "",
        summary: str = "",
        status: str = "completed",
        iterations: int = 0,
        error: str | None = None,
        trace_id: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            run_id = self._next_id("subagent_run")
            run = {
                "id": run_id,
                "agent_id": agent_id,
                "node_id": node_id,
                "task": _norm(task),
                "summary": _norm(summary)[:2000],
                "status": status,
                "iterations": int(iterations),
                "error": error,
                "trace_id": trace_id,
                "created_at": utc_now(),
            }
            self.data["subagent_runs"].append(run)
            if len(self.data["subagent_runs"]) > 200:
                self.data["subagent_runs"] = self.data["subagent_runs"][-200:]
            self._emit("subagent_run_recorded", {"run_id": run_id, "agent_id": agent_id, "node_id": node_id, "status": status})
            return copy.deepcopy(run)

    def list_subagent_runs(self) -> list[dict[str, Any]]:
        with self._lock:
            return copy.deepcopy(self.data["subagent_runs"])

    # ------------------------------------------------------------- read helpers
    def stats(self) -> dict[str, Any]:
        with self._lock:
            exploration = self.data["exploration"].values()
            intents = [node for node in exploration if node.get("type") == "intent"]
            findings = [node for node in exploration if node.get("type") == "finding"]
            intent_counts: dict[str, int] = {}
            for status in INTENT_STATUSES:
                intent_counts[status] = sum(1 for intent in intents if intent.get("status") == status)
            return {
                "goals": sum(1 for node in exploration if node.get("type") == "goal"),
                "goals_proven": sum(1 for node in exploration if node.get("type") == "goal" and node.get("status") == "proven"),
                "intents": len(intents),
                "intents_by_status": intent_counts,
                "facts": sum(1 for node in exploration if node.get("type") == "fact"),
                "findings": len(findings),
                "findings_verified": sum(1 for finding in findings if finding.get("verification_status") == "verified"),
                "hints": sum(1 for node in exploration if node.get("type") == "hint"),
                "assets": len(self.data["assets"]),
                "edges": len(self.data["edges"]),
                "todolist": len(self.data["todolist"]),
                "todolist_done": sum(1 for step in self.data["todolist"] if step.get("status") == "done"),
                "traces": len(self.data["traces"]),
                "subagent_runs": len(self.data["subagent_runs"]),
            }

    def uncovered_directions(self) -> list[dict[str, Any]]:
        """Directions the planner has not covered yet."""
        with self._lock:
            directions: list[dict[str, Any]] = []
            goals = [node for node in self.data["exploration"].values() if node.get("type") == "goal"]
            goal_children: dict[str, int] = {}
            for node in self.data["exploration"].values():
                if node.get("type") == "intent":
                    goal_children[node.get("goal_id")] = goal_children.get(node.get("goal_id"), 0) + 1
            for goal in sorted(goals, key=lambda item: _id_sort_key(item["id"])):
                if goal.get("status") == "open" and goal_children.get(goal["id"], 0) == 0:
                    directions.append(
                        {
                            "kind": "goal_without_intents",
                            "goal_id": goal["id"],
                            "title": goal.get("title"),
                            "hint": "Decompose this open goal into intents or dispatch the next todolist step.",
                        }
                    )
            coverage = self.asset_coverage()
            for row in coverage:
                if row["asset_type"] in ("service", "app", "endpoint") and not row["tested"]:
                    directions.append(
                        {
                            "kind": "untested_asset",
                            "asset_id": row["asset_id"],
                            "asset_type": row["asset_type"],
                            "value": row["value"],
                            "hint": "No completed intent has tested this asset yet.",
                        }
                    )
            return directions

    def get_node_context(self, node_id: str) -> dict[str, Any]:
        with self._lock:
            if node_id in self.data["assets"]:
                asset = copy.deepcopy(self.data["assets"][node_id])
                parents = [
                    copy.deepcopy(self.data["assets"][parent_id])
                    for parent_id in asset.get("parent_ids", [])
                    if parent_id in self.data["assets"]
                ]
                children = [
                    copy.deepcopy(item)
                    for item in self.data["assets"].values()
                    if item.get("parent_id") == node_id
                ]
                linked_nodes = []
                linked_intent_ids: set[str] = set()
                for exploration_id, anchor_ids in self.data["anchors"].items():
                    if node_id in anchor_ids and exploration_id in self.data["exploration"]:
                        node = copy.deepcopy(self.data["exploration"][exploration_id])
                        linked_nodes.append(node)
                        if node.get("type") == "intent":
                            linked_intent_ids.add(node["id"])
                coverage_row = next((row for row in self.asset_coverage() if row["asset_id"] == node_id), None)
                traces = [
                    summary
                    for summary in self.list_worker_traces(limit=200)
                    if summary.get("intent_id") in linked_intent_ids
                ]
                return {
                    "node_kind": "asset",
                    "node": asset,
                    "parents": parents,
                    "children": children,
                    "linked_exploration_nodes": linked_nodes,
                    "coverage": coverage_row,
                    "traces": traces,
                }
            node = self.data["exploration"].get(node_id)
            if not node:
                return {"error": f"node '{node_id}' not found"}
            edges = [
                copy.deepcopy(edge)
                for edge in self.data["edges"]
                if edge["source"] == node_id or edge["target"] == node_id
            ]
            anchor_ids = self.data["anchors"].get(node_id, [])
            anchors = [copy.deepcopy(self.data["assets"][aid]) for aid in anchor_ids if aid in self.data["assets"]]
            intent_ids: set[str] = set()
            if node.get("type") == "intent":
                intent_ids.add(node_id)
            elif node.get("source_intent_id"):
                intent_ids.add(str(node["source_intent_id"]))
            traces = [summary for summary in self.list_worker_traces(limit=200) if summary.get("intent_id") in intent_ids]
            return {
                "node_kind": "exploration",
                "node": copy.deepcopy(node),
                "edges": edges,
                "anchors": anchors,
                "traces": traces,
            }

    def get_graph_state(
        self,
        *,
        include_assets: bool = True,
        include_traces: bool = False,
        include_edges: bool = False,
    ) -> dict[str, Any]:
        with self._lock:
            exploration = sorted(self.data["exploration"].values(), key=lambda item: _id_sort_key(item["id"]))
            goals = [copy.deepcopy(node) for node in exploration if node.get("type") == "goal"]
            intents = [copy.deepcopy(node) for node in exploration if node.get("type") == "intent"]
            facts = [copy.deepcopy(node) for node in exploration if node.get("type") == "fact"]
            findings = [copy.deepcopy(node) for node in exploration if node.get("type") == "finding"]
            hints = [copy.deepcopy(node) for node in exploration if node.get("type") == "hint"]
            state: dict[str, Any] = {
                "task": copy.deepcopy(self.data["task"]),
                "stats": self.stats(),
                "goals": goals,
                "intents": intents,
                "facts": facts,
                "findings": findings,
                "hints": hints,
                "todolist": self.todolist(),
                "ready_todolist_steps": self.ready_todo_steps(),
                "uncovered_directions": self.uncovered_directions(),
                "anchors": copy.deepcopy(self.data["anchors"]),
            }
            if include_assets:
                assets = sorted(self.data["assets"].values(), key=lambda item: _id_sort_key(item["id"]))
                state["assets"] = [copy.deepcopy(asset) for asset in assets]
                state["asset_coverage"] = self.asset_coverage()
            if include_edges:
                state["edges"] = copy.deepcopy(self.data["edges"])
            if include_traces:
                state["worker_traces"] = self.list_worker_traces()
                state["subagent_runs"] = copy.deepcopy(self.data["subagent_runs"])
            return state


def load_graph(path: str | Path) -> ArtExGraphStore:
    """Load an ARTEX graph store from JSON."""
    return ArtExGraphStore.load(path)
