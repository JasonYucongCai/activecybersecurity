"""Methodology-specific sub-agents for the Kali cybersecurity platform.

Each agent reuses the OpenAI SDK agentic loop in `agent_loop.run_agent` with
its methodology document from `_methodologies/` loaded into the system prompt
and the Kali tool layer from `kali_tools`.

Agents:
- `reconnaissance` — `_methodologies/reconnaissance_01/reconnaissance_standard.md`
- `attack_01` — `_methodologies/Attack_01/attack_01_standard.md`
- `attack_02` — `_methodologies/Attack_02/attack_02_advanced.md`
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .agent_loop import AgentResult, EventCallback, run_agent
from .llm_config import LLMSettings

REPO_ROOT = Path(__file__).resolve().parents[2]
METHODOLOGY_ROOT = REPO_ROOT / "_methodologies"


@dataclass(frozen=True)
class MethodologyAgent:
    agent_id: str
    display_name: str
    role: str
    methodology_path: Path
    runner_path: Path


METHODOLOGY_AGENTS: dict[str, MethodologyAgent] = {
    "reconnaissance": MethodologyAgent(
        agent_id="reconnaissance",
        display_name="Reconnaissance Agent",
        role="Standard reconnaissance (reconnaissance_01): scope, DNS/subdomains, host/port/service discovery, web/TLS fingerprinting.",
        methodology_path=METHODOLOGY_ROOT / "reconnaissance_01" / "reconnaissance_standard.md",
        runner_path=METHODOLOGY_ROOT / "reconnaissance_01" / "run_recon.py",
    ),
    "attack_01": MethodologyAgent(
        agent_id="attack_01",
        display_name="Attack_01 Agent",
        role="Standard server/website attack method (Attack_01): fingerprint, content discovery, vulnerability scanning, targeted validation, controlled exploitation.",
        methodology_path=METHODOLOGY_ROOT / "Attack_01" / "attack_01_standard.md",
        runner_path=METHODOLOGY_ROOT / "Attack_01" / "run_attack_01.py",
    ),
    "attack_02": MethodologyAgent(
        agent_id="attack_02",
        display_name="Attack_02 Agent",
        role="Advanced server/website attack method (Attack_02): evasion, advanced exploitation, credential access, lateral movement, privilege escalation, C2/persistence simulation.",
        methodology_path=METHODOLOGY_ROOT / "Attack_02" / "attack_02_advanced.md",
        runner_path=METHODOLOGY_ROOT / "Attack_02" / "run_attack_02.py",
    ),
}

_ALIASES: dict[str, str] = {
    "recon": "reconnaissance",
    "reconnaissance": "reconnaissance",
    "reconnaissance_01": "reconnaissance",
    "reconnaissance agent": "reconnaissance",
    "reconagent": "reconnaissance",
    "attack1": "attack_01",
    "attack_1": "attack_01",
    "attack-01": "attack_01",
    "attack01": "attack_01",
    "attack_01": "attack_01",
    "attack 01": "attack_01",
    "attack2": "attack_02",
    "attack_2": "attack_02",
    "attack-02": "attack_02",
    "attack02": "attack_02",
    "attack_02": "attack_02",
    "attack 02": "attack_02",
}

BASE_AGENT_PROMPT = """You are a methodology-driven Kali Linux security-testing agent operating on the installed Kali WSL distribution through the in-process kali_win_core tool layer.

Authorization and safety rules:
- Only operate against targets the operator explicitly authorized (authorized lab, CTF, or owned systems).
- Never touch third-party or out-of-scope systems.
- Keep every command bounded and rate-limited; avoid denial of service, destructive actions, or mass scanning.
- Prefer tools from the _tools inventory: call list_kali_tools / list_kali_categories to discover them, then run_kali_tool with exact tool names and arguments.
- Use run_kali_command only for pipelines or standard Kali utilities not exposed as a single _tools entry.
- Inspect outputs before choosing the next step and record exact commands as evidence.

Methodology document (follow it step by step):
{methodology}

Execute the assigned task using the Kali tools according to this methodology. Keep the final answer concise and evidence-backed: summary, commands executed, findings, and recommended next steps for the next methodology agent."""


def get_agent(agent_id: str) -> MethodologyAgent:
    """Resolve an agent by id or alias (e.g. recon, attack1, attack_02)."""
    key = agent_id.strip().lower()
    canonical = _ALIASES.get(key, key)
    agent = METHODOLOGY_AGENTS.get(canonical)
    if agent is None:
        raise ValueError(f"Unknown methodology agent '{agent_id}'. Known agents: {', '.join(METHODOLOGY_AGENTS)}")
    return agent


def list_agents() -> list[dict[str, str]]:
    """List the methodology agents with their documents and runners."""
    return [
        {
            "agent": agent.agent_id,
            "display_name": agent.display_name,
            "role": agent.role,
            "methodology_path": str(agent.methodology_path),
            "runner_path": str(agent.runner_path),
        }
        for agent in METHODOLOGY_AGENTS.values()
    ]


def load_methodology(agent_id: str) -> str:
    """Read the methodology markdown document for an agent."""
    agent = get_agent(agent_id)
    path = agent.methodology_path
    if not path.exists():
        raise FileNotFoundError(f"Methodology document not found: {path}")
    return path.read_text(encoding="utf-8")


def build_system_prompt(agent_id: str) -> str:
    """Build the system prompt combining base rules and the methodology document."""
    agent = get_agent(agent_id)
    return BASE_AGENT_PROMPT.format(methodology=load_methodology(agent.agent_id))


def agent_info(agent_id: str) -> dict[str, Any]:
    """Return metadata for a methodology agent (for UI/CLI display)."""
    agent = get_agent(agent_id)
    return {
        "agent": agent.agent_id,
        "display_name": agent.display_name,
        "role": agent.role,
        "methodology_path": str(agent.methodology_path),
        "runner_path": str(agent.runner_path),
    }


def run_subagent(
    agent_id: str,
    task: str,
    *,
    settings: LLMSettings | None = None,
    max_iterations: int = 8,
    on_event: EventCallback | None = None,
) -> AgentResult:
    """Run one methodology agent's agentic loop for `task`."""
    agent = get_agent(agent_id)
    system_prompt = build_system_prompt(agent.agent_id)

    def tagged_event(event: str, data: dict[str, Any]) -> None:
        if on_event:
            on_event(event, {"agent": agent.agent_id, **data})

    return run_agent(
        task,
        settings=settings,
        max_iterations=max_iterations,
        on_event=tagged_event if on_event else None,
        system_prompt=system_prompt,
    )
