"""Orchestrating agentic loop for the three methodology sub-agents.

The orchestrator can:
- run as a supervisor LLM loop with function tools that call the
  `reconnaissance`, `attack_01`, and `attack_02` agents, or
- automatically execute the `Attack_01` workflow by running the recon agent,
  then the Attack_01 agent, then (optionally) the Attack_02 agent with the
  accumulated findings (`auto_execute_attack_01`).

Each sub-agent runs its own OpenAI SDK agentic loop over the Kali tool layer
(see `methodology_agents.py`). No local HTTP server is used.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any

from . import methodology_agents
from .agent_loop import AgentResult, EventCallback, run_agent
from .llm_config import LLMSettings, load_settings

ORCHESTRATOR_SYSTEM_PROMPT = """You are the attack-methodology orchestrator for the Kali cybersecurity platform.

You coordinate three methodology sub-agents, each of which is itself an agentic loop over the Kali tool layer:
- call_reconnaissance_agent: standard reconnaissance (reconnaissance_01) — attack-surface discovery.
- call_attack_01_agent: standard server/website attack (Attack_01) — fingerprint, content discovery, vuln scanning, targeted validation, controlled exploitation.
- call_attack_02_agent: advanced server/website attack (Attack_02) — evasion, advanced exploitation, credential access, lateral movement, privilege escalation, C2/persistence simulation.

Workflow guidance:
- To execute the standard Attack_01 methodology, first call call_reconnaissance_agent, pass its findings into call_attack_01_agent, then pass both results into call_attack_02_agent when advanced testing is authorized and requested.
- Give every sub-agent a clear, self-contained task that includes the target, scope/authorization context, and the relevant prior findings.
- Only operate against authorized lab, CTF, or owned systems. Never include third-party targets.
- After the sub-agents finish, return a concise consolidated report: target, phases completed, key findings with evidence, and recommended next steps."""

_TOOL_TO_AGENT: dict[str, str] = {
    "call_reconnaissance_agent": "reconnaissance",
    "call_attack_01_agent": "attack_01",
    "call_attack_02_agent": "attack_02",
}

ORCHESTRATOR_TOOLS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "call_reconnaissance_agent",
            "description": (
                "Invoke the reconnaissance sub-agent (reconnaissance_01 methodology): "
                "DNS/subdomains, host/port/service discovery, web/TLS fingerprinting. "
                "Authorized lab/owned targets only."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "task": {"type": "string", "description": "Self-contained recon task including target and scope."},
                    "max_iterations": {"type": "integer", "description": "Maximum agent iterations (default 8)."},
                },
                "required": ["task"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "call_attack_01_agent",
            "description": (
                "Invoke the Attack_01 sub-agent (standard server/website attack methodology): "
                "fingerprint, content discovery, vuln scanning, targeted validation, controlled exploitation. "
                "Authorized lab/owned targets only."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "task": {"type": "string", "description": "Self-contained attack_01 task including target, scope, and recon findings."},
                    "max_iterations": {"type": "integer", "description": "Maximum agent iterations (default 8)."},
                },
                "required": ["task"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "call_attack_02_agent",
            "description": (
                "Invoke the Attack_02 sub-agent (advanced server/website attack methodology): "
                "evasion, advanced exploitation, credential access, lateral movement, privilege escalation, C2/persistence simulation. "
                "Authorized lab scope only."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "task": {"type": "string", "description": "Self-contained attack_02 task including target, scope, and prior findings."},
                    "max_iterations": {"type": "integer", "description": "Maximum agent iterations (default 8)."},
                },
                "required": ["task"],
            },
        },
    },
]

MAX_FINDINGS_CHARS = 8000


@dataclass
class SubagentInvocation:
    agent: str
    task: str
    final_answer: str
    iterations: int
    stopped_reason: str = "final_answer"
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    elapsed_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent": self.agent,
            "task": self.task,
            "final_answer": self.final_answer,
            "iterations": self.iterations,
            "stopped_reason": self.stopped_reason,
            "tool_calls": self.tool_calls,
            "elapsed_seconds": self.elapsed_seconds,
        }


@dataclass
class OrchestrationResult:
    mode: str
    final_answer: str
    invocations: list[SubagentInvocation] = field(default_factory=list)
    model: str = ""
    provider: str = ""
    stopped_reason: str = "final_answer"
    iterations: int = 0
    supervisor: AgentResult | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "final_answer": self.final_answer,
            "model": self.model,
            "provider": self.provider,
            "stopped_reason": self.stopped_reason,
            "iterations": self.iterations,
            "invocations": [invocation.to_dict() for invocation in self.invocations],
        }


def _clip(text: str, limit: int = MAX_FINDINGS_CHARS) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n... [truncated {len(text) - limit} chars]"


def _event(on_event: EventCallback | None, event: str, data: dict[str, Any]) -> None:
    if on_event:
        try:
            on_event(event, data)
        except Exception:  # noqa: BLE001
            pass


def _invoke_subagent(
    agent_id: str,
    task: str,
    settings: LLMSettings,
    max_iterations: int,
    on_event: EventCallback | None,
) -> SubagentInvocation:
    started = time.time()
    _event(on_event, "subagent_start", {"agent": agent_id, "task": task, "max_iterations": max_iterations})
    try:
        result = methodology_agents.run_subagent(
            agent_id,
            task,
            settings=settings,
            max_iterations=max_iterations,
            on_event=on_event,
        )
        invocation = SubagentInvocation(
            agent=agent_id,
            task=task,
            final_answer=result.final_answer,
            iterations=result.iterations,
            stopped_reason=result.stopped_reason,
            tool_calls=[
                {"iteration": record.iteration, "name": record.name, "arguments": record.arguments}
                for record in result.tool_records
            ],
            elapsed_seconds=round(time.time() - started, 2),
        )
        _event(
            on_event,
            "subagent_finish",
            {
                "agent": agent_id,
                "iterations": invocation.iterations,
                "stopped_reason": invocation.stopped_reason,
                "tool_calls": len(invocation.tool_calls),
                "elapsed_seconds": invocation.elapsed_seconds,
            },
        )
        return invocation
    except Exception as exc:  # noqa: BLE001
        invocation = SubagentInvocation(
            agent=agent_id,
            task=task,
            final_answer=f"Sub-agent error: {exc}",
            iterations=0,
            stopped_reason="error",
            elapsed_seconds=round(time.time() - started, 2),
        )
        _event(on_event, "subagent_error", {"agent": agent_id, "error": str(exc)})
        return invocation


def _build_dispatcher(
    *,
    settings: LLMSettings,
    subagent_max_iterations: int,
    invocations: list[SubagentInvocation],
    on_event: EventCallback | None,
):
    def dispatch(tool_name: str, arguments: dict[str, Any]) -> str:
        agent_id = _TOOL_TO_AGENT.get(tool_name)
        if agent_id is None:
            return json.dumps({"error": f"Unknown orchestrator tool '{tool_name}'"}, ensure_ascii=False)
        task = str(arguments.get("task") or "").strip()
        if not task:
            return json.dumps({"error": "task is empty"}, ensure_ascii=False)
        try:
            max_iterations = int(arguments.get("max_iterations") or subagent_max_iterations)
        except (TypeError, ValueError):
            max_iterations = subagent_max_iterations
        max_iterations = max(1, min(max_iterations, 30))
        invocation = _invoke_subagent(agent_id, task, settings, max_iterations, on_event)
        invocations.append(invocation)
        return json.dumps(
            {
                "agent": agent_id,
                "final_answer": invocation.final_answer,
                "iterations": invocation.iterations,
                "stopped_reason": invocation.stopped_reason,
                "tool_calls": invocation.tool_calls,
            },
            ensure_ascii=False,
        )

    return dispatch


def run_orchestrator(
    task: str,
    *,
    settings: LLMSettings | None = None,
    max_iterations: int = 10,
    subagent_max_iterations: int = 8,
    on_event: EventCallback | None = None,
) -> OrchestrationResult:
    """Run the supervisor agentic loop that coordinates the three sub-agents.

    The supervisor model decides which methodology agents to call through the
    `call_reconnaissance_agent`, `call_attack_01_agent`, and
    `call_attack_02_agent` function tools.
    """
    if not task.strip():
        raise ValueError("task is empty")
    resolved = settings or load_settings()
    invocations: list[SubagentInvocation] = []
    dispatcher = _build_dispatcher(
        settings=resolved,
        subagent_max_iterations=subagent_max_iterations,
        invocations=invocations,
        on_event=on_event,
    )
    supervisor = run_agent(
        task,
        settings=resolved,
        max_iterations=max_iterations,
        on_event=on_event,
        system_prompt=ORCHESTRATOR_SYSTEM_PROMPT,
        tools=ORCHESTRATOR_TOOLS,
        tool_dispatcher=dispatcher,
    )
    return OrchestrationResult(
        mode="orchestrator",
        final_answer=supervisor.final_answer,
        invocations=invocations,
        model=resolved.model,
        provider=resolved.provider,
        stopped_reason=supervisor.stopped_reason,
        iterations=supervisor.iterations,
        supervisor=supervisor,
    )


def _phase_report(invocation: SubagentInvocation) -> str:
    return (
        f"### {methodology_agents.get_agent(invocation.agent).display_name} "
        f"(iterations={invocation.iterations}, tool_calls={len(invocation.tool_calls)}, "
        f"stopped={invocation.stopped_reason})\n\n{invocation.final_answer.strip() or '(no final answer)'}"
    )


def auto_execute_attack_01(
    target: str,
    *,
    settings: LLMSettings | None = None,
    include_attack_02: bool = True,
    recon_max_iterations: int = 6,
    attack_01_max_iterations: int = 8,
    attack_02_max_iterations: int = 8,
    on_event: EventCallback | None = None,
) -> OrchestrationResult:
    """Automatically execute Attack_01: recon -> attack_01 -> (optional) attack_02.

    Each phase runs its methodology sub-agent with the previous phases' findings
    included in the task. Emits sub-agent events through `on_event`.
    """
    if not target.strip():
        raise ValueError("target is empty")
    resolved = settings or load_settings()
    invocations: list[SubagentInvocation] = []

    recon_task = (
        f"Authorized lab target: {target}.\n"
        "Execute the reconnaissance_01 standard methodology against this target using the Kali tools. "
        "Gather DNS/subdomains if it is a domain, host discovery, bounded port/service scan, web/TLS "
        "fingerprint, bounded content discovery, and a low-noise vulnerability scan. Stay rate-limited "
        "and do not exploit. Return a structured attack-surface summary: hosts, open ports/services/versions, "
        "web stack, interesting paths/parameters, and candidate targets for Attack_01."
    )
    recon = _invoke_subagent("reconnaissance", recon_task, resolved, max(1, recon_max_iterations), on_event)
    invocations.append(recon)

    attack_01_task = (
        f"Authorized lab target: {target}.\n"
        "Execute the Attack_01 standard server/website attack methodology against this target using the "
        "Kali tools and the reconnaissance findings below. Run fingerprint, content discovery, bounded "
        "vulnerability scanning, and targeted validation where findings justify it. Use controlled, "
        "non-destructive validation only. Return concrete findings with commands/evidence, confirmed "
        "weaknesses, exploitation results (if any), and recommended next steps.\n\n"
        f"Reconnaissance findings:\n{_clip(recon.final_answer)}"
    )
    attack_01 = _invoke_subagent("attack_01", attack_01_task, resolved, max(1, attack_01_max_iterations), on_event)
    invocations.append(attack_01)

    sections = [
        f"# Attack_01 orchestration report\n\nTarget: {target}\nMode: automatic (reconnaissance -> attack_01"
        + (" -> attack_02" if include_attack_02 else "")
        + ")",
        _phase_report(recon),
        _phase_report(attack_01),
    ]

    if include_attack_02:
        attack_02_task = (
            f"Authorized lab target: {target}.\n"
            "Execute the Attack_02 advanced server/website attack methodology against this target using the "
            "Kali tools and the reconnaissance and Attack_01 findings below. Only run steps that are "
            "appropriate for the authorized lab scope; avoid destructive actions and out-of-scope targets. "
            "Return chained findings, credential/access evidence, privilege-escalation results (if any), "
            "cleanup actions, and remediation guidance.\n\n"
            f"Reconnaissance findings:\n{_clip(recon.final_answer)}\n\n"
            f"Attack_01 findings:\n{_clip(attack_01.final_answer)}"
        )
        attack_02 = _invoke_subagent(
            "attack_02",
            attack_02_task,
            resolved,
            max(1, attack_02_max_iterations),
            on_event,
        )
        invocations.append(attack_02)
        sections.append(_phase_report(attack_02))

    return OrchestrationResult(
        mode="auto_attack_01",
        final_answer="\n\n".join(sections),
        invocations=invocations,
        model=resolved.model,
        provider=resolved.provider,
        stopped_reason="completed",
        iterations=len(invocations),
    )
