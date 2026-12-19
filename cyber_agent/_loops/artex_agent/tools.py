"""Tool schemas and dispatcher for the ARTEX-style agent loops.

The tool surface exposes the dual graphs from
``cyber_agent/_special_tools/artex_graph.py`` plus the Kali ``_tools``
inventory and runner from ``cyber_agent/_loops/kali_tools.py``.

Roles:
- ``planner``: reads exploration/asset state, sets goals, records the durable
  todolist, adds intents, dispatches subagents and calls ``prove_goal``.
- ``worker``: confined to one claimed intent; discovers and runs Kali tools and
  writes assets/facts/findings/hints back into both graphs.
- ``subagent``: a node-scoped agent loop that works on one goal/intent/fact/
  finding/hint/asset node.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Callable

from .. import kali_tools
from ..._special_tools.artex_graph import ArtExGraphStore

MAX_TRACE_TEXT = 8000

_KALI_SCHEMAS: dict[str, dict[str, Any]] = {
    tool["function"]["name"]: tool for tool in kali_tools.OPENAI_TOOLS
}


def _fn(name: str, description: str, properties: dict[str, Any] | None = None, required: list[str] | None = None) -> dict[str, Any]:
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": {
                "type": "object",
                "properties": properties or {},
                "required": required or [],
            },
        },
    }


TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    # ------------------------------------------------------------ graph reads
    "get_graph_state": _fn(
        "get_graph_state",
        "Read the task's exploration graph (goals, intents, facts, findings, hints, todolist, uncovered directions) and optionally the shared asset graph.",
        {
            "include_assets": {"type": "boolean", "description": "Include asset graph and coverage ledger (default true)."},
            "include_traces": {"type": "boolean", "description": "Include worker trace summaries and subagent runs (default false)."},
            "include_edges": {"type": "boolean", "description": "Include lineage edges (default false)."},
        },
    ),
    "get_asset_coverage": _fn(
        "get_asset_coverage",
        "Return the asset coverage ledger: which assets are tested, which have findings, and linked intents/facts/findings.",
    ),
    "get_node_context": _fn(
        "get_node_context",
        "Read one exploration or asset node with its edges, anchors, assets, coverage row, related nodes and traces.",
        {"node_id": {"type": "string", "description": "Node id, e.g. goal-1, intent-2, fact-1, finding-1, asset-3."}},
        ["node_id"],
    ),
    "get_intent_context": _fn(
        "get_intent_context",
        "Return the claimed intent, its goal, anchored assets, related facts/findings/hints, todolist step, shared trace summaries and uncovered directions.",
    ),
    # --------------------------------------------------------------- planning
    "set_goals": _fn(
        "set_goals",
        "Create goals for this task (deduplicated by title). Each goal must be provable from facts/findings.",
        {
            "goals": {
                "type": "array",
                "description": "Goal objects.",
                "items": {
                    "type": "object",
                    "properties": {
                        "title": {"type": "string"},
                        "description": {"type": "string"},
                        "criteria": {"type": "array", "items": {"type": "string"}},
                    },
                    "required": ["title"],
                },
            }
        },
        ["goals"],
    ),
    "add_intent": _fn(
        "add_intent",
        "Dispatch one concrete testing intent (direction) under a goal. Only add an intent for an uncovered direction; duplicates are rejected automatically.",
        {
            "goal_id": {"type": "string", "description": "Target goal id (defaults to the first open goal)."},
            "title": {"type": "string", "description": "Short action-oriented intent title."},
            "description": {"type": "string", "description": "Detailed instructions for the worker, including target and scope."},
            "target": {"type": "string", "description": "Target host/URL for this intent (defaults to task target)."},
            "asset_ids": {"type": "array", "items": {"type": "string"}, "description": "Asset ids this intent will test."},
            "priority": {"type": "integer", "description": "Lower numbers are claimed first (default 100)."},
            "phase": {"type": "string", "description": "Optional phase label such as recon, enumerate or validate."},
        },
        ["title"],
    ),
    "record_todolist": _fn(
        "record_todolist",
        "Record the durable ordered attack chain for this task. The chain is retained across planner wake-ups and each step is dispatched only when its prerequisites are satisfied by facts/findings/assets.",
        {
            "steps": {
                "type": "array",
                "description": "Ordered chain steps.",
                "items": {
                    "type": "object",
                    "properties": {
                        "title": {"type": "string"},
                        "description": {"type": "string"},
                        "target": {"type": "string"},
                        "phase": {"type": "string"},
                        "prerequisites": {
                            "type": "array",
                            "description": "Prerequisites evaluated against the graph. Examples: {'type':'fact_contains','value':'service'}, {'type':'finding_exists','verified':true}, {'type':'any_fact','min':1}, {'type':'asset_type','value':'service'}, {'type':'step_done','value':'todo-1'}.",
                            "items": {"type": "object"},
                        },
                    },
                    "required": ["title"],
                },
            },
            "replace": {"type": "boolean", "description": "Replace the retained chain (default false: record once, preserve state)."},
        },
        ["steps"],
    ),
    "dispatch_todo_step": _fn(
        "dispatch_todo_step",
        "Dispatch a ready todolist step as an intent when its prerequisites are already satisfied by facts/findings.",
        {"step_id": {"type": "string", "description": "Todolist step id, e.g. todo-2."}},
        ["step_id"],
    ),
    "prove_goal": _fn(
        "prove_goal",
        "Mark a goal proven with evidence. Only call when facts/findings in the graph support the goal criteria; the last proven goal closes the task.",
        {
            "goal_id": {"type": "string", "description": "Goal id to prove (defaults to the first open goal)."},
            "evidence": {"type": "string", "description": "Concise evidence summary, citing fact/finding ids or trace observations."},
            "evidence_node_ids": {"type": "array", "items": {"type": "string"}, "description": "Fact/finding/hint node ids that prove the goal."},
        },
    ),
    "run_subagent": _fn(
        "run_subagent",
        "Ask a node-scoped subagent loop to work on one graph node: goal_agent, asset_agent, intent_agent, fact_agent, finding_agent or trace_agent.",
        {
            "agent_id": {"type": "string", "enum": ["goal_agent", "asset_agent", "intent_agent", "fact_agent", "finding_agent", "trace_agent"]},
            "node_id": {"type": "string", "description": "Node id the subagent should work on."},
            "task": {"type": "string", "description": "Optional extra instruction for the subagent."},
            "max_iterations": {"type": "integer", "description": "Subagent loop max iterations (default 6)."},
        },
        ["agent_id", "node_id"],
    ),
    # -------------------------------------------------------------- write-back
    "add_asset": _fn(
        "add_asset",
        "Submit a raw asset observation into the shared asset graph. The program computes deduplication keys and parent-child relationships.",
        {
            "asset_type": {"type": "string", "enum": ["root_domain", "subdomain", "ip", "service", "app", "endpoint"]},
            "value": {"type": "string", "description": "Raw observed value, e.g. 127.0.0.1, 127.0.0.1:80/tcp, http://127.0.0.1/login."},
            "parent_id": {"type": "string", "description": "Optional parent asset id."},
            "metadata": {"type": "object", "description": "Optional structured metadata (port, protocol, banner, etc.)."},
        },
        ["asset_type", "value"],
    ),
    "link_anchors": _fn(
        "link_anchors",
        "Anchor the current intent/node to concrete asset ids in the asset graph.",
        {
            "node_id": {"type": "string", "description": "Exploration node id (workers always anchor their own claimed intent)."},
            "asset_ids": {"type": "array", "items": {"type": "string"}},
        },
        ["asset_ids"],
    ),
    "add_fact": _fn(
        "add_fact",
        "Write a durable fact into the exploration graph, derived from the current intent/node. Prefer one concrete, reusable fact per observation.",
        {
            "content": {"type": "string", "description": "Fact statement."},
            "asset_ids": {"type": "array", "items": {"type": "string"}, "description": "Asset ids this fact refers to (defaults to the intent's anchors)."},
            "confidence": {"type": "string", "enum": ["low", "medium", "high"]},
        },
        ["content"],
    ),
    "add_finding": _fn(
        "add_finding",
        "Write a finding into the exploration graph with evidence from the tool output. Findings remain unverified until validated.",
        {
            "title": {"type": "string"},
            "severity": {"type": "string", "enum": ["info", "low", "medium", "high", "critical"]},
            "description": {"type": "string"},
            "evidence": {"type": "string", "description": "Verbatim command/response evidence supporting the finding."},
            "asset_ids": {"type": "array", "items": {"type": "string"}},
            "verification_status": {"type": "string", "enum": ["unverified", "verified", "rejected", "cannot_confirm"]},
        },
        ["title", "description", "evidence"],
    ),
    "add_hint": _fn(
        "add_hint",
        "Write a reusable hint/lead into the exploration graph (direction, hidden parameter, next check).",
        {
            "content": {"type": "string"},
            "asset_ids": {"type": "array", "items": {"type": "string"}},
        },
        ["content"],
    ),
    "record_observation": _fn(
        "record_observation",
        "Record a non-fact observation (error message, response snippet, hidden parameter, banner) in the current worker trace so later workers can find it with search_all_worker_traces.",
        {
            "content": {"type": "string"},
            "asset_ids": {"type": "array", "items": {"type": "string"}},
        },
        ["content"],
    ),
    "update_finding": _fn(
        "update_finding",
        "Update a finding after validation (verification status, note, evidence, severity).",
        {
            "finding_id": {"type": "string"},
            "verification_status": {"type": "string", "enum": ["unverified", "verified", "rejected", "cannot_confirm"]},
            "verification_note": {"type": "string"},
            "evidence": {"type": "string"},
            "severity": {"type": "string", "enum": ["info", "low", "medium", "high", "critical"]},
            "description": {"type": "string"},
            "title": {"type": "string"},
        },
        ["finding_id"],
    ),
    "complete_intent": _fn(
        "complete_intent",
        "Mark the currently claimed intent done, failed or blocked and stop. Only the claimed intent can be completed.",
        {
            "status": {"type": "string", "enum": ["done", "failed", "blocked"]},
            "summary": {"type": "string", "description": "Short outcome summary for the planner."},
        },
        ["status", "summary"],
    ),
    # ----------------------------------------------------------- trace memory
    "list_worker_traces": _fn(
        "list_worker_traces",
        "List worker/subagent execution trace summaries, optionally filtered by intent or worker.",
        {
            "intent_id": {"type": "string"},
            "worker_id": {"type": "string"},
            "limit": {"type": "integer"},
        },
    ),
    "get_worker_trace": _fn(
        "get_worker_trace",
        "Read one complete worker/subagent execution trace (steps and observations).",
        {"trace_id": {"type": "string"}},
        ["trace_id"],
    ),
    "search_all_worker_traces": _fn(
        "search_all_worker_traces",
        "Search every worker/subagent execution trace for reusable observations (error messages, response snippets, hidden parameters).",
        {
            "query": {"type": "string", "description": "Substring or space-separated keywords."},
            "limit": {"type": "integer"},
        },
        ["query"],
    ),
    # ------------------------------------------------------------ Kali tools
    "list_kali_categories": _KALI_SCHEMAS["list_kali_categories"],
    "list_kali_tools": _KALI_SCHEMAS["list_kali_tools"],
    "run_kali_tool": _KALI_SCHEMAS["run_kali_tool"],
    "run_kali_command": _KALI_SCHEMAS["run_kali_command"],
}

PLANNER_TOOL_NAMES: list[str] = [
    "get_graph_state",
    "get_asset_coverage",
    "get_node_context",
    "set_goals",
    "add_intent",
    "record_todolist",
    "dispatch_todo_step",
    "prove_goal",
    "run_subagent",
    "list_worker_traces",
    "get_worker_trace",
    "search_all_worker_traces",
    "list_kali_categories",
    "list_kali_tools",
]

WORKER_TOOL_NAMES: list[str] = [
    "get_intent_context",
    "get_graph_state",
    "get_node_context",
    "list_worker_traces",
    "get_worker_trace",
    "search_all_worker_traces",
    "list_kali_categories",
    "list_kali_tools",
    "run_kali_tool",
    "run_kali_command",
    "add_asset",
    "link_anchors",
    "add_fact",
    "add_finding",
    "add_hint",
    "record_observation",
    "complete_intent",
]

SUBAGENT_BASE_TOOL_NAMES: list[str] = [
    "get_node_context",
    "get_graph_state",
    "list_worker_traces",
    "get_worker_trace",
    "search_all_worker_traces",
    "list_kali_categories",
    "list_kali_tools",
    "run_kali_tool",
    "run_kali_command",
    "add_asset",
    "link_anchors",
    "add_fact",
    "add_finding",
    "add_hint",
    "record_observation",
]

SUBAGENT_TOOL_EXTRAS: dict[str, list[str]] = {
    "goal_agent": ["add_intent", "record_todolist", "dispatch_todo_step", "prove_goal"],
    "asset_agent": [],
    "intent_agent": [],
    "fact_agent": [],
    "finding_agent": ["update_finding"],
    "trace_agent": [],
}

_WRITE_TOOLS = {
    "add_asset",
    "link_anchors",
    "add_fact",
    "add_finding",
    "add_hint",
    "update_finding",
    "complete_intent",
    "set_goals",
    "add_intent",
    "record_todolist",
    "dispatch_todo_step",
    "prove_goal",
    "run_subagent",
}
_KALI_EXEC_TOOLS = {"run_kali_tool", "run_kali_command"}


@dataclass
class ToolContext:
    store: ArtExGraphStore
    role: str  # planner | worker | subagent
    worker_id: str | None = None
    intent_id: str | None = None
    trace_id: str | None = None
    node_id: str | None = None
    agent_id: str | None = None
    subagent_runner: Callable[..., Any] | None = None
    intent_completed: bool = False


def allowed_tool_names(context: ToolContext) -> list[str]:
    if context.role == "planner":
        return list(PLANNER_TOOL_NAMES)
    if context.role == "worker":
        return list(WORKER_TOOL_NAMES)
    if context.role == "subagent":
        extras = SUBAGENT_TOOL_EXTRAS.get(str(context.agent_id or ""), [])
        names: list[str] = []
        for name in [*SUBAGENT_BASE_TOOL_NAMES, *extras]:
            if name not in names:
                names.append(name)
        return names
    return []


def schemas_for(names: list[str]) -> list[dict[str, Any]]:
    return [TOOL_SCHEMAS[name] for name in names if name in TOOL_SCHEMAS]


def role_schemas(context: ToolContext) -> list[dict[str, Any]]:
    return schemas_for(allowed_tool_names(context))


def dispatch(context: ToolContext, tool_name: str, arguments: dict[str, Any]) -> str:
    """Execute a tool call for the given role context and return JSON."""
    args = arguments if isinstance(arguments, dict) else {}
    allowed = allowed_tool_names(context)
    if tool_name not in allowed:
        return _json({"error": f"Tool '{tool_name}' is not available to role '{context.role}'.", "allowed": allowed})
    try:
        payload = _handle(context, tool_name, args)
    except Exception as exc:  # noqa: BLE001
        payload = {"error": str(exc), "tool": tool_name}
        _trace(context, tool_name, args, payload)
        return _json(payload)
    _trace(context, tool_name, args, payload)
    return _json(payload)


def _json(payload: Any) -> str:
    return json.dumps(payload, ensure_ascii=False, default=str)


def _clip_text(value: Any, limit: int = MAX_TRACE_TEXT) -> str:
    text = str(value or "")
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n... [truncated {len(text) - limit} chars]"


def _trace(context: ToolContext, tool_name: str, args: dict[str, Any], payload: Any) -> None:
    if not context.trace_id:
        return
    try:
        observation: str | None = None
        content: str | None = None
        metadata: dict[str, Any] = {}
        if tool_name == "record_observation":
            kind = "observation"
            content = _clip_text(args.get("content", ""))
            metadata["asset_ids"] = args.get("asset_ids") or []
        elif tool_name in _KALI_EXEC_TOOLS:
            kind = "tool_call"
            if isinstance(payload, dict):
                if payload.get("error"):
                    observation = f"error: {payload.get('error')}"
                else:
                    observation = "\n".join(
                        part
                        for part in [
                            f"command: {payload.get('command') or ' '.join(payload.get('argv', []))}",
                            f"exit_code: {payload.get('exit_code')}",
                            "stdout:\n" + str(payload.get("stdout") or ""),
                            ("stderr:\n" + str(payload.get("stderr") or "")) if payload.get("stderr") else "",
                        ]
                        if part
                    )
            else:
                observation = _clip_text(payload)
        elif tool_name in _WRITE_TOOLS:
            kind = "writeback"
            content = _clip_text(_json(payload), 2000)
        else:
            kind = "read"
            content = _clip_text(_json(payload), 800)
        context.store.append_trace_step(
            context.trace_id,
            kind,
            tool=tool_name,
            arguments=args,
            observation=observation,
            content=content,
            node_id=context.node_id,
            metadata=metadata,
        )
    except Exception:  # noqa: BLE001 - trace failures must not break the tool call
        pass


def _as_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _subagent_source(context: ToolContext) -> tuple[str | None, str | None, list[str]]:
    """Resolve source intent/node/asset context for subagent write-backs."""
    source_intent_id: str | None = context.intent_id
    source_node_id: str | None = context.node_id
    default_assets: list[str] = []
    if context.role != "subagent" or not context.node_id:
        return source_intent_id, None if context.role == "worker" else source_node_id, default_assets
    node_ctx = context.store.get_node_context(context.node_id)
    if node_ctx.get("node_kind") == "asset":
        default_assets = [context.node_id]
        source_node_id = None
        return source_intent_id, source_node_id, default_assets
    node = node_ctx.get("node") or {}
    node_type = node.get("type")
    if node_type == "intent":
        source_intent_id = node.get("id")
    elif node.get("source_intent_id"):
        source_intent_id = node.get("source_intent_id")
    return source_intent_id, source_node_id, default_assets


def _handle(context: ToolContext, name: str, args: dict[str, Any]) -> dict[str, Any]:
    store = context.store

    # ------------------------------------------------------------ graph reads
    if name == "get_graph_state":
        return store.get_graph_state(
            include_assets=_as_bool(args.get("include_assets"), True),
            include_traces=_as_bool(args.get("include_traces"), False),
            include_edges=_as_bool(args.get("include_edges"), False),
        )
    if name == "get_asset_coverage":
        return {"coverage": store.asset_coverage(), "stats": store.stats()}
    if name == "get_node_context":
        node_id = str(args.get("node_id") or "").strip()
        if not node_id:
            raise ValueError("node_id is required")
        return store.get_node_context(node_id)
    if name == "get_intent_context":
        if not context.intent_id:
            raise ValueError("no intent is claimed in this context")
        intent_ctx = store.get_node_context(context.intent_id)
        intent = intent_ctx.get("node") or {}
        goal = next((item for item in store.list_goals() if item["id"] == intent.get("goal_id")), None)
        state = store.get_graph_state(include_assets=False, include_traces=False)
        related_facts = [item for item in state["facts"] if item.get("source_intent_id") == context.intent_id]
        related_findings = [item for item in state["findings"] if item.get("source_intent_id") == context.intent_id]
        related_hints = [item for item in state["hints"] if item.get("source_intent_id") == context.intent_id]
        todo_step = next((step for step in store.todolist() if step.get("intent_id") == context.intent_id), None)
        return {
            "intent": intent,
            "goal": goal,
            "anchors": intent_ctx.get("anchors", []),
            "edges": intent_ctx.get("edges", []),
            "worker_traces": store.list_worker_traces(limit=20),
            "related_facts": related_facts,
            "related_findings": related_findings,
            "related_hints": related_hints,
            "todolist_step": todo_step,
            "graph_facts": state["facts"],
            "graph_findings": state["findings"],
            "graph_hints": state["hints"],
            "uncovered_directions": state["uncovered_directions"],
        }

    # --------------------------------------------------------------- planning
    if name == "set_goals":
        goals = args.get("goals")
        if not isinstance(goals, list) or not goals:
            raise ValueError("goals must be a non-empty array")
        created = store.set_goals(goals)
        return {"goals": created, "all_goals": store.list_goals()}
    if name == "add_intent":
        title = str(args.get("title") or "").strip()
        if not title:
            raise ValueError("title is required")
        asset_ids = [str(item) for item in (args.get("asset_ids") or []) if item]
        intent = store.add_intent(
            title,
            goal_id=args.get("goal_id"),
            description=str(args.get("description") or ""),
            target=args.get("target"),
            asset_ids=asset_ids,
            priority=int(args.get("priority") or 100),
            phase=str(args.get("phase") or "general"),
        )
        return {"intent": intent, "deduplicated": bool(intent.get("deduplicated"))}
    if name == "record_todolist":
        steps = args.get("steps")
        if not isinstance(steps, list):
            raise ValueError("steps must be an array")
        todolist = store.record_todolist(steps, replace=_as_bool(args.get("replace"), False))
        return {"todolist": todolist}
    if name == "dispatch_todo_step":
        step_id = str(args.get("step_id") or "").strip()
        if not step_id:
            raise ValueError("step_id is required")
        step = next((item for item in store.todolist() if item["id"] == step_id), None)
        if not step:
            raise ValueError(f"todolist step '{step_id}' not found")
        if step.get("status") != "pending" or step.get("intent_id"):
            return {"dispatched": False, "reason": f"step status is {step.get('status')}", "step": step}
        if not store.is_todo_step_ready(step_id):
            return {"dispatched": False, "reason": "prerequisites are not satisfied by current facts/findings", "step": step}
        intent = store.add_intent(
            str(step["title"]),
            description=str(step.get("description") or ""),
            target=str(step.get("target") or store.data["task"].get("target") or ""),
            phase=str(step.get("phase") or "general"),
            todo_step_id=step_id,
            metadata={"todo_step_id": step_id, "phase": step.get("phase") or "general"},
        )
        updated = store.update_todo_step(step_id, status="dispatched", intent_id=intent["id"])
        return {"dispatched": True, "intent": intent, "step": updated}
    if name == "prove_goal":
        evidence_node_ids = [str(item) for item in (args.get("evidence_node_ids") or []) if item]
        goal = store.prove_goal(
            args.get("goal_id"),
            evidence=str(args.get("evidence") or ""),
            proven_by=f"{context.role}:{context.agent_id or context.worker_id or 'planner'}",
            evidence_node_ids=evidence_node_ids,
        )
        return {"goal": goal, "all_goals_proven": store.all_goals_proven()}
    if name == "run_subagent":
        if context.subagent_runner is None:
            raise ValueError("subagent dispatch is not configured in this context")
        agent_id = str(args.get("agent_id") or "").strip()
        node_id = str(args.get("node_id") or "").strip()
        if not agent_id or not node_id:
            raise ValueError("agent_id and node_id are required")
        result = context.subagent_runner(
            agent_id,
            node_id,
            str(args.get("task") or ""),
            int(args.get("max_iterations") or 6),
        )
        if hasattr(result, "to_dict"):
            return result.to_dict()
        return dict(result) if isinstance(result, dict) else {"result": str(result)}

    # ----------------------------------------------------------- write-backs
    if name == "add_asset":
        asset_type = str(args.get("asset_type") or "").strip().lower()
        value = str(args.get("value") or "").strip()
        if not asset_type or not value:
            raise ValueError("asset_type and value are required")
        metadata = args.get("metadata") if isinstance(args.get("metadata"), dict) else None
        asset = store.add_asset(
            asset_type,
            value,
            parent_id=args.get("parent_id"),
            metadata=metadata,
            discovered_by=context.intent_id or context.node_id,
        )
        anchored_to: str | None = None
        anchor_node = context.intent_id if context.role == "worker" else (context.node_id if context.role == "subagent" else None)
        if anchor_node:
            try:
                store.link_anchors(anchor_node, [asset["id"]])
                anchored_to = anchor_node
            except ValueError:
                anchored_to = None
        return {"asset": asset, "created": bool(asset.get("created")), "anchored_to": anchored_to}
    if name == "link_anchors":
        asset_ids = [str(item) for item in (args.get("asset_ids") or []) if item]
        if context.role == "worker":
            node_id = context.intent_id
        else:
            node_id = str(args.get("node_id") or context.node_id or context.intent_id or "")
        if not node_id:
            raise ValueError("node_id is required")
        anchored = store.link_anchors(node_id, asset_ids)
        return {"node_id": node_id, "asset_ids": anchored}
    if name == "add_fact":
        content = str(args.get("content") or "").strip()
        if not content:
            raise ValueError("content is required")
        source_intent_id, source_node_id, default_assets = _subagent_source(context)
        asset_ids = [str(item) for item in (args.get("asset_ids") or []) if item] or default_assets
        fact = store.add_fact(
            content,
            source_intent_id=source_intent_id,
            source_node_id=source_node_id,
            asset_ids=asset_ids,
            confidence=str(args.get("confidence") or "medium"),
        )
        return {"fact": fact}
    if name == "add_finding":
        title = str(args.get("title") or "").strip()
        if not title:
            raise ValueError("title is required")
        source_intent_id, source_node_id, default_assets = _subagent_source(context)
        asset_ids = [str(item) for item in (args.get("asset_ids") or []) if item] or default_assets
        finding = store.add_finding(
            title,
            severity=str(args.get("severity") or "medium"),
            description=str(args.get("description") or ""),
            evidence=str(args.get("evidence") or ""),
            source_intent_id=source_intent_id,
            source_node_id=source_node_id,
            asset_ids=asset_ids,
            verification_status=str(args.get("verification_status") or "unverified"),
        )
        return {"finding": finding}
    if name == "add_hint":
        content = str(args.get("content") or "").strip()
        if not content:
            raise ValueError("content is required")
        source_intent_id, source_node_id, default_assets = _subagent_source(context)
        asset_ids = [str(item) for item in (args.get("asset_ids") or []) if item] or default_assets
        hint = store.add_hint(
            content,
            source_intent_id=source_intent_id,
            source_node_id=source_node_id,
            asset_ids=asset_ids,
        )
        return {"hint": hint}
    if name == "update_finding":
        finding_id = str(args.get("finding_id") or "").strip()
        if not finding_id:
            raise ValueError("finding_id is required")
        fields = {
            key: args.get(key)
            for key in ("title", "severity", "description", "evidence", "verification_status", "verification_note")
            if args.get(key) is not None
        }
        finding = store.update_finding(finding_id, **fields)
        return {"finding": finding}
    if name == "record_observation":
        if not context.trace_id:
            raise ValueError("no trace is active for this context")
        content = str(args.get("content") or "").strip()
        if not content:
            raise ValueError("content is required")
        return {"recorded": True, "trace_id": context.trace_id, "content": content}
    if name == "complete_intent":
        if context.role != "worker" or not context.intent_id:
            raise ValueError("complete_intent is only available to a worker with a claimed intent")
        intent = store.complete_intent(
            context.intent_id,
            str(args.get("status") or "done"),
            str(args.get("summary") or ""),
        )
        context.intent_completed = True
        return {"intent": intent}

    # --------------------------------------------------------- trace memory
    if name == "list_worker_traces":
        limit = int(args.get("limit") or 50)
        return {"traces": store.list_worker_traces(intent_id=args.get("intent_id"), worker_id=args.get("worker_id"), limit=limit)}
    if name == "get_worker_trace":
        trace_id = str(args.get("trace_id") or "").strip()
        if not trace_id:
            raise ValueError("trace_id is required")
        return store.get_worker_trace(trace_id)
    if name == "search_all_worker_traces":
        query = str(args.get("query") or "").strip()
        if not query:
            raise ValueError("query is required")
        hits = store.search_all_worker_traces(query, limit=int(args.get("limit") or 20))
        return {"query": query, "hits": hits}

    # -------------------------------------------------------------- Kali tools
    if name == "list_kali_categories":
        return {"categories": kali_tools.list_categories()}
    if name == "list_kali_tools":
        return kali_tools.list_tools(
            category=args.get("category"),
            search=args.get("search"),
            available_only=_as_bool(args.get("available_only"), True),
            limit=int(args.get("limit") or 40),
        )
    if name in ("run_kali_tool", "run_kali_command"):
        raw = kali_tools.dispatch(name, args)
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {"result": parsed}

    raise ValueError(f"Unhandled tool '{name}'")
