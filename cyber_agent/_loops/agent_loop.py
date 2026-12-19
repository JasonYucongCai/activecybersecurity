"""OpenAI SDK agentic loop for the Kali cybersecurity platform.

The agent receives a task, can discover and run available Kali tools from the
`_tools` inventory via `kali_tools`, and iterates until it produces a final
answer or reaches `max_iterations`.

Usage (see run_agent.py for CLI):

    from cyber_agent._loops.agent_loop import run_agent
    result = run_agent("Enumerate services on 127.0.0.1 with nmap")
    print(result.final_answer)
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Callable

from . import kali_tools
from .llm_config import LLMSettings, load_settings

SYSTEM_PROMPT = """You are an autonomous Kali Linux security-testing agent operating on the installed Kali WSL distribution through the in-process kali_win_core tool layer.

Guidelines:
- Only operate against targets the operator is explicitly authorized to test (labs, CTFs, or owned systems).
- Prefer tools from the _tools inventory: call list_kali_tools / list_kali_categories to discover them, then run_kali_tool with the exact tool name and arguments.
- Use run_kali_command only for pipelines or commands not covered by a single _tools entry.
- Keep commands bounded; avoid destructive actions, denial of service, or mass scanning of third-party hosts.
- Inspect tool output before deciding the next step, and summarize findings with concrete evidence (commands run and key output).
- When the task is complete, return a concise report: summary, commands executed, findings, and recommended next steps."""


@dataclass
class ToolRecord:
    iteration: int
    name: str
    arguments: dict[str, Any]
    result: str


@dataclass
class AgentResult:
    final_answer: str
    iterations: int
    model: str
    provider: str
    tool_records: list[ToolRecord] = field(default_factory=list)
    messages: list[dict[str, Any]] = field(default_factory=list)
    stopped_reason: str = "final_answer"


EventCallback = Callable[[str, dict[str, Any]], None]


def _emit(on_event: EventCallback | None, event: str, data: dict[str, Any]) -> None:
    if on_event:
        try:
            on_event(event, data)
        except Exception:  # noqa: BLE001
            pass


def _parse_arguments(raw: str | None) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return {"_raw": raw}
    return parsed if isinstance(parsed, dict) else {"value": parsed}


def _create_client(settings: LLMSettings) -> Any:
    try:
        from openai import OpenAI
    except ImportError as exc:  # pragma: no cover - dependency missing
        raise RuntimeError(
            "The 'openai' package is required. Install it with: .venv\\Scripts\\python.exe -m pip install openai"
        ) from exc
    kwargs: dict[str, Any] = {}
    if settings.api_key:
        kwargs["api_key"] = settings.api_key
    elif settings.is_local:
        kwargs["api_key"] = "local"
    if settings.base_url:
        kwargs["base_url"] = settings.base_url
    return OpenAI(**kwargs)


def _run_chat_completions(
    client: Any,
    settings: LLMSettings,
    task: str,
    max_iterations: int,
    on_event: EventCallback | None,
    system_prompt: str,
    tool_defs: list[dict[str, Any]],
    tool_dispatcher: Callable[[str, dict[str, Any]], str],
) -> AgentResult:
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": task},
    ]
    records: list[ToolRecord] = []
    for iteration in range(1, max_iterations + 1):
        _emit(on_event, "iteration", {"iteration": iteration, "model": settings.model})
        response = client.chat.completions.create(
            model=settings.model,
            messages=messages,
            tools=tool_defs,
            tool_choice="auto",
        )
        if not response.choices:
            return AgentResult("", iteration, settings.model, settings.provider, records, messages, "empty_response")
        message = response.choices[0].message
        tool_calls = getattr(message, "tool_calls", None)
        if tool_calls:
            assistant_payload = message.model_dump(exclude_none=True)
            messages.append(assistant_payload)
            for call in tool_calls:
                name = call.function.name
                arguments = _parse_arguments(call.function.arguments)
                _emit(on_event, "tool_call", {"iteration": iteration, "tool": name, "arguments": arguments})
                result = tool_dispatcher(name, arguments)
                records.append(ToolRecord(iteration, name, arguments, result))
                _emit(on_event, "tool_result", {"iteration": iteration, "tool": name, "result": result[:2000]})
                messages.append({"role": "tool", "tool_call_id": call.id, "content": result})
            continue
        content = message.content or ""
        messages.append({"role": "assistant", "content": content})
        _emit(on_event, "final", {"iteration": iteration, "answer": content})
        return AgentResult(content, iteration, settings.model, settings.provider, records, messages, "final_answer")
    return AgentResult(
        "Reached the maximum number of iterations without a final answer.",
        max_iterations,
        settings.model,
        settings.provider,
        records,
        messages,
        "max_iterations",
    )


def _responses_tool_schemas(tool_defs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    schemas: list[dict[str, Any]] = []
    for tool in tool_defs:
        function = tool.get("function", {})
        schemas.append(
            {
                "type": "function",
                "name": function.get("name"),
                "description": function.get("description", ""),
                "parameters": function.get("parameters", {"type": "object", "properties": {}}),
            }
        )
    return schemas


def _extract_output_text(response: Any) -> str:
    text = getattr(response, "output_text", None)
    if text:
        return str(text)
    parts: list[str] = []
    for item in getattr(response, "output", []) or []:
        if getattr(item, "type", "") != "message":
            continue
        for content in getattr(item, "content", []) or []:
            value = getattr(content, "text", None)
            if value:
                parts.append(str(value))
    return "\n".join(parts)


def _run_responses_api(
    client: Any,
    settings: LLMSettings,
    task: str,
    max_iterations: int,
    on_event: EventCallback | None,
    system_prompt: str,
    tool_defs: list[dict[str, Any]],
    tool_dispatcher: Callable[[str, dict[str, Any]], str],
) -> AgentResult:
    input_items: list[dict[str, Any]] = [{"role": "user", "content": task}]
    tools = _responses_tool_schemas(tool_defs)
    records: list[ToolRecord] = []
    for iteration in range(1, max_iterations + 1):
        _emit(on_event, "iteration", {"iteration": iteration, "model": settings.model})
        response = client.responses.create(
            model=settings.model,
            instructions=system_prompt,
            input=input_items,
            tools=tools,
        )
        output_items = list(getattr(response, "output", []) or [])
        function_calls = [item for item in output_items if getattr(item, "type", "") == "function_call"]
        if not function_calls:
            content = _extract_output_text(response)
            input_items.append({"role": "assistant", "content": content})
            _emit(on_event, "final", {"iteration": iteration, "answer": content})
            return AgentResult(content, iteration, settings.model, settings.provider, records, input_items, "final_answer")
        for item in output_items:
            if hasattr(item, "model_dump"):
                input_items.append(item.model_dump(exclude_none=True))
        for call in function_calls:
            name = getattr(call, "name", "")
            arguments = _parse_arguments(getattr(call, "arguments", None))
            _emit(on_event, "tool_call", {"iteration": iteration, "tool": name, "arguments": arguments})
            result = tool_dispatcher(name, arguments)
            records.append(ToolRecord(iteration, name, arguments, result))
            _emit(on_event, "tool_result", {"iteration": iteration, "tool": name, "result": result[:2000]})
            input_items.append({"type": "function_call_output", "call_id": getattr(call, "call_id", ""), "output": result})
    return AgentResult(
        "Reached the maximum number of iterations without a final answer.",
        max_iterations,
        settings.model,
        settings.provider,
        records,
        input_items,
        "max_iterations",
    )


def run_agent(
    task: str,
    *,
    settings: LLMSettings | None = None,
    max_iterations: int = 12,
    on_event: EventCallback | None = None,
    system_prompt: str | None = None,
    tools: list[dict[str, Any]] | None = None,
    tool_dispatcher: Callable[[str, dict[str, Any]], str] | None = None,
) -> AgentResult:
    """Run the agentic loop for `task` until a final answer or max_iterations.

    Optional keyword arguments let specialized agents and orchestrators reuse
    the same loop with a custom system prompt, tool schemas, and dispatcher.
    """
    if not task.strip():
        raise ValueError("task is empty")
    resolved = settings or load_settings()
    client = _create_client(resolved)
    prompt = system_prompt or SYSTEM_PROMPT
    tool_defs = tools if tools is not None else kali_tools.OPENAI_TOOLS
    dispatcher = tool_dispatcher or kali_tools.dispatch
    if resolved.api_type == "responses":
        return _run_responses_api(client, resolved, task, max_iterations, on_event, prompt, tool_defs, dispatcher)
    return _run_chat_completions(client, resolved, task, max_iterations, on_event, prompt, tool_defs, dispatcher)
