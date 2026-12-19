"""Event-driven ARTEX engine loop.

Replicates the ARTEX multi-agent loop without Postgres/Docker:

- any graph change wakes the planner (``graph_change`` events);
- the planner reads the exploration graph, judges goals, records the durable
  todolist and dispatches intents only for uncovered directions;
- workers claim one intent each, execute it with Kali tools from ``_tools``,
  write assets/facts/findings back into both graphs, then stop;
- node-scoped subagents can work on goals/assets/intents/facts/findings/traces;
- ``prove_goal`` closes the task once the last goal is proven.

The engine runs the event-driven rounds sequentially, with bounded concurrent
workers per round, and persists the graph to ``runtime/artex/tasks/``.
"""

from __future__ import annotations

import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from ..llm_config import LLMSettings, load_settings
from ..._special_tools.artex_graph import ArtExGraphStore
from . import planner as artex_planner
from . import subagents as artex_subagents
from . import worker as artex_worker

REPO_ROOT = Path(__file__).resolve().parents[3]
RUNTIME_TASKS_DIR = REPO_ROOT / "runtime" / "artex" / "tasks"
EventCallback = Callable[[str, dict[str, Any]], None]


def _slug(text: str, limit: int = 28) -> str:
    value = re.sub(r"[^A-Za-z0-9]+", "-", str(text or "")).strip("-").lower()
    return value[:limit].strip("-") or "target"


@dataclass
class EngineResult:
    task_id: str
    task: str
    target: str
    status: str
    final_answer: str
    rounds: int
    use_llm: bool
    model: str = ""
    provider: str = ""
    summary: dict[str, Any] = field(default_factory=dict)
    graph_path: str | None = None
    events: int = 0
    elapsed_seconds: float = 0.0
    error: str | None = None
    graph: ArtExGraphStore | None = field(default=None, repr=False, compare=False)

    def to_dict(self, *, include_graph: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "task_id": self.task_id,
            "task": self.task,
            "target": self.target,
            "status": self.status,
            "final_answer": self.final_answer,
            "rounds": self.rounds,
            "use_llm": self.use_llm,
            "model": self.model,
            "provider": self.provider,
            "summary": self.summary,
            "graph_path": self.graph_path,
            "events": self.events,
            "elapsed_seconds": self.elapsed_seconds,
            "error": self.error,
        }
        if include_graph and self.graph is not None:
            payload["graph"] = self.graph.to_dict()
        return payload


class ArtexEngine:
    """One ARTEX task: planner + workers + node subagents over dual graphs."""

    def __init__(
        self,
        task: str,
        target: str,
        *,
        task_id: str | None = None,
        store: ArtExGraphStore | None = None,
        settings: LLMSettings | None = None,
        use_llm: bool = True,
        max_rounds: int = 8,
        max_workers: int = 2,
        max_planner_iterations: int = 8,
        max_worker_iterations: int = 8,
        max_subagent_iterations: int = 6,
        max_subagents: int = 6,
        enable_subagents: bool = True,
        demo_run_kali: bool = False,
        fallback_heuristic: bool = True,
        authorized: bool = True,
        persist: bool = True,
        on_event: EventCallback | None = None,
        model: str | None = None,
    ) -> None:
        if not authorized:
            raise ValueError("ArtexEngine requires authorized=True (authorized lab/owned targets only).")
        target = (target or "").strip()
        if not target:
            match = re.search(r"https?://[^\s,;]+", task or "")
            if match:
                target = match.group(0)
            else:
                host_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", task or "")
                target = host_match.group(0) if host_match else "127.0.0.1"
        if not (task or "").strip():
            task = f"Assess the authorized lab target {target}"
        if use_llm and settings is None:
            settings = load_settings()
        if settings is not None and model:
            settings.model = model
        resolved_task_id = task_id or (
            f"artex-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{_slug(target)}"
        )
        if store is None:
            path = (RUNTIME_TASKS_DIR / f"{resolved_task_id}.json") if persist else None
            store = ArtExGraphStore(resolved_task_id, task=task, target=target, path=path)
            if persist:
                store.save()
        self.task = task
        self.target = target
        self.store = store
        self.settings = settings
        self.use_llm = bool(use_llm)
        self.max_rounds = max(1, int(max_rounds))
        self.max_workers = max(1, int(max_workers))
        self.max_planner_iterations = max(1, int(max_planner_iterations))
        self.max_worker_iterations = max(1, int(max_worker_iterations))
        self.max_subagent_iterations = max(1, int(max_subagent_iterations))
        self.max_subagents = max(0, int(max_subagents))
        self.enable_subagents = bool(enable_subagents) and self.max_subagents > 0
        self.demo_run_kali = bool(demo_run_kali)
        self.fallback_heuristic = bool(fallback_heuristic)
        self.persist = bool(persist)
        self.on_event = on_event
        self._emit_lock = threading.Lock()
        self._event_counter = 0
        self._subagent_runs = 0
        self._subagent_done: set[tuple[str, str]] = set()
        self._worker_counter = 0
        self._cancel = threading.Event()
        self._current_round = 0
        self.store.subscribe(self._on_store_event)

    # ----------------------------------------------------------------- events
    def _emit(self, event: str, data: dict[str, Any] | None = None) -> None:
        payload = dict(data or {})
        with self._emit_lock:
            self._event_counter += 1
        if self.on_event:
            try:
                self.on_event(event, payload)
            except Exception:  # noqa: BLE001
                pass

    def _on_store_event(self, event: str, data: dict[str, Any]) -> None:
        # Any graph change wakes the planner on the next round.
        self._emit("graph_change", {"store_event": event, **data})

    def cancel(self) -> None:
        self._cancel.set()

    @property
    def cancelled(self) -> bool:
        return self._cancel.is_set()

    def _save(self) -> None:
        if self.persist and self.store.path is not None:
            try:
                self.store.save()
            except Exception as exc:  # noqa: BLE001
                self._emit("graph_save_error", {"error": str(exc)})

    # ------------------------------------------------------------------- run
    def run(self) -> EngineResult:
        started = time.time()
        status = "running"
        error: str | None = None
        rounds = 0
        model = self.settings.model if self.settings else ""
        provider = self.settings.provider if self.settings else ""
        self._emit(
            "engine_start",
            {
                "task_id": self.store.data["task"]["id"],
                "task": self.task,
                "target": self.target,
                "use_llm": self.use_llm,
                "model": model,
                "provider": provider,
                "max_rounds": self.max_rounds,
            },
        )
        try:
            for round_index in range(1, self.max_rounds + 1):
                if self._cancel.is_set():
                    status = "cancelled"
                    break
                rounds = round_index
                self._current_round = round_index
                version_before = self.store.version
                self._emit("round_start", {"round": round_index, "version": version_before})
                self._run_planner(round_index)
                if self._cancel.is_set():
                    status = "cancelled"
                    break
                if self.store.all_goals_proven():
                    status = "done"
                    break
                materialized = self._materialize_ready_todo_steps()
                pending = self.store.pending_intents()
                worker_outcomes: list[dict[str, Any]] = []
                if pending:
                    worker_outcomes = self._run_workers_round(round_index, pending)
                if self._cancel.is_set():
                    status = "cancelled"
                    break
                subagent_results: list[dict[str, Any]] = []
                if self.enable_subagents:
                    subagent_results = self._run_auto_subagents(round_index)
                if self.store.all_goals_proven():
                    status = "done"
                    break
                self._save()
                changed = (
                    self.store.version != version_before
                    or bool(materialized)
                    or bool(worker_outcomes)
                    or bool(subagent_results)
                )
                if not changed:
                    status = "stalled"
                    self._emit("engine_stalled", {"round": round_index, "reason": "no graph change and no pending work"})
                    break
            else:
                status = "done" if self.store.all_goals_proven() else "max_rounds"
        except Exception as exc:  # noqa: BLE001
            status = "error"
            error = str(exc)
            self._emit("engine_error", {"error": error})
        finally:
            self._emit("engine_finish", {"status": status, "rounds": rounds, "stats": self.store.stats()})
            try:
                self.store.unsubscribe(self._on_store_event)
            except Exception:  # noqa: BLE001
                pass
            self._save()

        summary = self._build_summary(status, rounds, started)
        result = EngineResult(
            task_id=self.store.data["task"]["id"],
            task=self.task,
            target=self.target,
            status=status,
            final_answer=summary,
            rounds=rounds,
            use_llm=self.use_llm,
            model=model,
            provider=provider,
            summary=self.store.stats(),
            graph_path=str(self.store.path) if self.store.path else None,
            events=self._event_counter,
            elapsed_seconds=round(time.time() - started, 2),
            error=error,
            graph=self.store,
        )
        return result

    # --------------------------------------------------------------- planner
    def _run_planner(self, round_index: int) -> dict[str, Any]:
        self._emit("planner_start", {"round": round_index, "mode": "llm" if self.use_llm else "heuristic"})
        if self.use_llm:
            try:
                result = artex_planner.run_planner_round(
                    self.store,
                    task=self.task,
                    target=self.target,
                    round_index=round_index,
                    settings=self.settings,
                    max_iterations=self.max_planner_iterations,
                    on_event=self._emit,
                    subagent_runner=self._planner_subagent_runner,
                )
                summary = (result.final_answer or "").strip()
                outcome = {
                    "mode": "llm",
                    "actions": [],
                    "summary": summary,
                    "iterations": result.iterations,
                    "tool_calls": len(result.tool_records),
                    "stopped_reason": result.stopped_reason,
                }
                self._emit(
                    "planner_finish",
                    {
                        "round": round_index,
                        "mode": "llm",
                        "iterations": result.iterations,
                        "tool_calls": len(result.tool_records),
                        "stopped_reason": result.stopped_reason,
                        "summary": summary[:800],
                    },
                )
                return outcome
            except Exception as exc:  # noqa: BLE001
                self._emit("planner_error", {"round": round_index, "error": str(exc)})
                if not self.fallback_heuristic:
                    raise
                self._emit("llm_fallback", {"component": "planner", "reason": str(exc)})
        heuristic = artex_planner.HeuristicPlanner(self.target)
        outcome = heuristic.plan(self.store, round_index=round_index, enable_subagents=self.enable_subagents)
        self._emit(
            "planner_finish",
            {
                "round": round_index,
                "mode": outcome.get("mode", "heuristic"),
                "actions": outcome.get("actions", []),
                "summary": outcome.get("summary", ""),
            },
        )
        return outcome

    def _planner_subagent_runner(self, agent_id: str, node_id: str, task: str = "", max_iterations: int = 6) -> dict[str, Any]:
        return self._execute_subagent(
            agent_id,
            node_id,
            task,
            max_iterations=max_iterations,
            source="planner",
        )

    # ----------------------------------------------------------- todolist/dispatch
    def _materialize_ready_todo_steps(self) -> list[dict[str, Any]]:
        created: list[dict[str, Any]] = []
        for step in self.store.ready_todo_steps():
            intent = self.store.add_intent(
                str(step["title"]),
                description=str(step.get("description") or ""),
                target=str(step.get("target") or self.target),
                phase=str(step.get("phase") or "general"),
                todo_step_id=step["id"],
                metadata={"todo_step_id": step["id"], "phase": step.get("phase") or "general"},
            )
            step_status = "done" if intent.get("status") == "done" else "dispatched"
            self.store.update_todo_step(step["id"], status=step_status, intent_id=intent["id"])
            self._emit(
                "todo_step_dispatched",
                {
                    "step_id": step["id"],
                    "intent_id": intent["id"],
                    "title": intent.get("title"),
                    "deduplicated": bool(intent.get("deduplicated")),
                },
            )
            created.append(intent)
        return created

    # ---------------------------------------------------------------- workers
    def _run_workers_round(self, round_index: int, pending: list[dict[str, Any]]) -> list[dict[str, Any]]:
        claimed: list[tuple[str, dict[str, Any]]] = []
        for intent in pending[: self.max_workers]:
            self._worker_counter += 1
            worker_id = f"worker-{self._worker_counter}"
            claimed_intent = self.store.claim_intent(worker_id, intent_id=intent["id"])
            if claimed_intent:
                claimed.append((worker_id, claimed_intent))
        if not claimed:
            return []
        outcomes: list[dict[str, Any]] = []
        if len(claimed) == 1:
            outcomes.append(self._execute_worker(*claimed[0]))
        else:
            with ThreadPoolExecutor(max_workers=len(claimed), thread_name_prefix=f"artex-w{round_index}") as pool:
                futures = [pool.submit(self._execute_worker, worker_id, intent) for worker_id, intent in claimed]
                for future in futures:
                    try:
                        outcomes.append(future.result())
                    except Exception as exc:  # noqa: BLE001
                        outcomes.append({"status": "failed", "summary": f"worker thread error: {exc}"})
        self._emit(
            "workers_round_finished",
            {"round": round_index, "count": len(outcomes), "outcomes": outcomes},
        )
        return outcomes

    def _execute_worker(self, worker_id: str, intent: dict[str, Any]) -> dict[str, Any]:
        self._emit(
            "worker_start",
            {
                "role": "worker",
                "worker_id": worker_id,
                "intent_id": intent["id"],
                "title": intent.get("title"),
                "phase": intent.get("phase"),
            },
        )
        try:
            outcome = artex_worker.run_worker(
                self.store,
                intent,
                worker_id,
                task=self.task,
                target=self.target,
                settings=self.settings,
                use_llm=self.use_llm,
                max_iterations=self.max_worker_iterations,
                on_event=self._emit,
                fallback_heuristic=self.fallback_heuristic,
                demo_run_kali=self.demo_run_kali,
            )
        except Exception as exc:  # noqa: BLE001
            try:
                self.store.complete_intent(intent["id"], "failed", f"worker error: {exc}")
            except Exception:  # noqa: BLE001
                pass
            outcome = {
                "worker_id": worker_id,
                "intent_id": intent["id"],
                "status": "failed",
                "summary": f"worker error: {exc}",
                "iterations": 0,
                "tool_calls": 0,
                "fallback_used": False,
            }
            self._emit("worker_error", {"role": "worker", "worker_id": worker_id, "intent_id": intent["id"], "error": str(exc)})
        self._emit(
            "worker_finish",
            {
                "role": "worker",
                "worker_id": worker_id,
                "intent_id": intent["id"],
                "status": outcome.get("status"),
                "summary": str(outcome.get("summary") or "")[:600],
                "fallback_used": bool(outcome.get("fallback_used")),
                "trace_id": outcome.get("trace_id"),
            },
        )
        return outcome

    # --------------------------------------------------------------- subagents
    def _subagent_candidates(self) -> list[tuple[str, str, str]]:
        state = self.store.get_graph_state(include_assets=True, include_traces=False)
        candidates: list[tuple[str, str, str]] = []

        for finding in state.get("findings", []):
            status = str(finding.get("verification_status") or "unverified")
            if status not in ("verified", "rejected") and ("finding_agent", finding["id"]) not in self._subagent_done:
                candidates.append(
                    (
                        "finding_agent",
                        finding["id"],
                        f"Validate the finding '{finding.get('title')}' against its evidence and worker traces.",
                    )
                )

        for goal in state.get("goals", []):
            if goal.get("status") == "proven":
                continue
            goal_intents = [item for item in state.get("intents", []) if item.get("goal_id") == goal["id"]]
            if not goal_intents and ("goal_agent", goal["id"]) not in self._subagent_done:
                candidates.append(("goal_agent", goal["id"], f"Decompose goal '{goal.get('title')}' into intents."))

        traces = state.get("stats", {}).get("traces", 0)
        if traces:
            hints_text = " ".join(str(item.get("content", "")).lower() for item in state.get("hints", []))
            if "trace observation" not in hints_text:
                done_intents = [item for item in state.get("intents", []) if item.get("status") == "done"]
                if done_intents:
                    node_id = done_intents[-1]["id"]
                elif state.get("goals"):
                    node_id = state["goals"][0]["id"]
                else:
                    node_id = None
                if node_id and ("trace_agent", node_id) not in self._subagent_done:
                    candidates.append(
                        (
                            "trace_agent",
                            node_id,
                            "Search all worker traces for useful observations not yet recorded as facts/hints.",
                        )
                    )

        assets = state.get("assets", [])
        for asset in assets:
            if asset.get("asset_type") == "service":
                has_app = any(
                    child.get("asset_type") == "app" and child.get("parent_id") == asset["id"] for child in assets
                )
                if not has_app and ("asset_agent", asset["id"]) not in self._subagent_done:
                    candidates.append(
                        (
                            "asset_agent",
                            asset["id"],
                            "Enrich this service asset with web application children if applicable.",
                        )
                    )

        for fact in state.get("facts", []):
            if ("fact_agent", fact["id"]) in self._subagent_done:
                continue
            already_reviewed = any(hint.get("source_node_id") == fact["id"] for hint in state.get("hints", []))
            if not already_reviewed:
                candidates.append(("fact_agent", fact["id"], "Review this fact and record a derived lead if useful."))

        return candidates

    def _run_auto_subagents(self, round_index: int) -> list[dict[str, Any]]:
        if not self.enable_subagents:
            return []
        remaining = self.max_subagents - self._subagent_runs
        if remaining <= 0:
            return []
        results: list[dict[str, Any]] = []
        per_round_cap = min(3, remaining)
        for agent_id, node_id, task in self._subagent_candidates():
            if len(results) >= per_round_cap or self._cancel.is_set():
                break
            key = (agent_id, node_id)
            if key in self._subagent_done:
                continue
            self._subagent_done.add(key)
            result = self._execute_subagent(agent_id, node_id, task, source="engine")
            results.append(result)
            if self._subagent_runs >= self.max_subagents:
                break
        return results

    def _execute_subagent(
        self,
        agent_id: str,
        node_id: str,
        task: str = "",
        *,
        max_iterations: int | None = None,
        source: str = "engine",
    ) -> dict[str, Any]:
        self._subagent_runs += 1
        self._emit(
            "subagent_start",
            {
                "role": "subagent",
                "agent_id": agent_id,
                "node_id": node_id,
                "task": task,
                "source": source,
                "round": self._current_round,
            },
        )
        try:
            result = artex_subagents.run_graph_subagent(
                agent_id,
                node_id,
                self.store,
                settings=self.settings,
                use_llm=self.use_llm,
                max_iterations=max_iterations or self.max_subagent_iterations,
                on_event=self._emit,
                fallback_heuristic=self.fallback_heuristic,
                task=task,
            )
        except Exception as exc:  # noqa: BLE001
            result = {
                "agent_id": agent_id,
                "node_id": node_id,
                "status": "failed",
                "summary": f"Subagent error: {exc}",
                "error": str(exc),
                "iterations": 0,
                "tool_calls": 0,
                "fallback_used": False,
            }
            try:
                run = self.store.record_subagent_run(agent_id, node_id, task=task, summary=result["summary"], status="failed", error=str(exc))
                result["run"] = run
            except Exception:  # noqa: BLE001
                pass
            self._emit("subagent_error", {"role": "subagent", "agent_id": agent_id, "node_id": node_id, "error": str(exc)})
        if result.get("fallback_used"):
            self._emit(
                "llm_fallback",
                {"component": f"subagent:{agent_id}", "node_id": node_id, "reason": "LLM subagent call failed; heuristic subagent used."},
            )
        self._emit(
            "subagent_finish",
            {
                "role": "subagent",
                "agent_id": agent_id,
                "node_id": node_id,
                "status": result.get("status"),
                "summary": str(result.get("summary") or "")[:600],
                "iterations": result.get("iterations", 0),
                "trace_id": result.get("trace_id"),
                "fallback_used": bool(result.get("fallback_used")),
            },
        )
        return result

    # ----------------------------------------------------------------- summary
    def _build_summary(self, status: str, rounds: int, started: float) -> str:
        stats = self.store.stats()
        goals = self.store.list_goals()
        findings = self.store.list_findings()
        intents = self.store.list_intents()
        subagent_runs = self.store.list_subagent_runs()
        lines = [
            "# ARTEX task summary",
            f"- Task id: {self.store.data['task']['id']}",
            f"- Target: {self.target}",
            f"- Status: {status}",
            f"- Mode: {'LLM' if self.use_llm else 'offline heuristic demo'}",
            f"- Rounds: {rounds} / {self.max_rounds}",
            f"- Elapsed: {round(time.time() - started, 2)}s",
            "",
            "## Goals",
        ]
        for goal in goals:
            lines.append(f"- {goal['id']} [{goal.get('status')}] {goal.get('title')}")
            if goal.get("proof_evidence"):
                lines.append(f"  proof: {goal['proof_evidence']}")
        lines.append("")
        lines.append("## Graph stats")
        lines.append(
            f"- intents: {stats['intents']} ({stats['intents_by_status']}), facts: {stats['facts']}, "
            f"findings: {stats['findings']} (verified {stats['findings_verified']}), hints: {stats['hints']}, "
            f"assets: {stats['assets']}, edges: {stats['edges']}"
        )
        lines.append(
            f"- todolist: {stats['todolist']} steps ({stats['todolist_done']} done), traces: {stats['traces']}, "
            f"subagent runs: {stats['subagent_runs']}"
        )
        lines.append("")
        lines.append("## Intents")
        for intent in intents:
            lines.append(f"- {intent['id']} [{intent.get('status')}] {intent.get('title')} ({intent.get('phase')})")
        if findings:
            lines.append("")
            lines.append("## Findings")
            for finding in findings:
                lines.append(
                    f"- {finding['id']} [{finding.get('severity')}/{finding.get('verification_status')}] {finding.get('title')}"
                )
                if finding.get("evidence"):
                    lines.append(f"  evidence: {str(finding['evidence'])[:300]}")
        if subagent_runs:
            lines.append("")
            lines.append("## Subagent runs")
            for run in subagent_runs:
                lines.append(f"- {run.get('agent_id')} on {run.get('node_id')}: {run.get('status')} — {str(run.get('summary'))[:200]}")
        if self.store.path:
            lines.append("")
            lines.append(f"Graph persisted at: {self.store.path}")
        return "\n".join(lines)


def run_demo(
    task: str,
    target: str,
    *,
    max_rounds: int = 8,
    max_workers: int = 2,
    enable_subagents: bool = True,
    max_subagents: int = 6,
    demo_run_kali: bool = False,
    persist: bool = True,
    task_id: str | None = None,
    on_event: EventCallback | None = None,
) -> EngineResult:
    """Run the deterministic offline ARTEX demo (no LLM calls)."""
    engine = ArtexEngine(
        task,
        target,
        task_id=task_id,
        use_llm=False,
        max_rounds=max_rounds,
        max_workers=max_workers,
        max_subagent_iterations=2,
        enable_subagents=enable_subagents,
        max_subagents=max_subagents,
        demo_run_kali=demo_run_kali,
        persist=persist,
        on_event=on_event,
    )
    return engine.run()


def run_artex(
    task: str,
    target: str,
    *,
    settings: LLMSettings | None = None,
    model: str | None = None,
    max_rounds: int = 8,
    max_workers: int = 2,
    max_planner_iterations: int = 8,
    max_worker_iterations: int = 8,
    enable_subagents: bool = True,
    max_subagents: int = 6,
    fallback_heuristic: bool = True,
    persist: bool = True,
    task_id: str | None = None,
    on_event: EventCallback | None = None,
) -> EngineResult:
    """Run the LLM-driven ARTEX engine."""
    engine = ArtexEngine(
        task,
        target,
        task_id=task_id,
        settings=settings,
        use_llm=True,
        model=model,
        max_rounds=max_rounds,
        max_workers=max_workers,
        max_planner_iterations=max_planner_iterations,
        max_worker_iterations=max_worker_iterations,
        enable_subagents=enable_subagents,
        max_subagents=max_subagents,
        fallback_heuristic=fallback_heuristic,
        persist=persist,
        on_event=on_event,
    )
    return engine.run()
