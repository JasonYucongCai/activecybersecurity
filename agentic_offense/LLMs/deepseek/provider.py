"""
DeepSeek Flash LLM Provider — OpenAI-compatible wrapper
=======================================================
Defaults to **deepseek-v4-flash** (fast, low-cost) with thinking disabled —
ideal for rapid agentic counter-strike turns. Supports runtime model
switching if a heavier model is needed.

Handles:
  • Client init (API key, base URL from Config)
  • Model selection / runtime switching
  • Thinking mode auto-disabled for flash models
  • Streaming accumulation → ChatCompletion-like result
"""

from __future__ import annotations

import logging
from typing import Optional

from openai import OpenAI

from ...config import Config

logger = logging.getLogger("offense.llms.deepseek")


class DeepSeekProvider:
    """LLM provider for the DeepSeek API (flash default)."""

    def __init__(self, model: Optional[str] = None):
        self._client = OpenAI(
            api_key=Config.DEEPSEEK_API_KEY,
            base_url=Config.DEEPSEEK_BASE_URL,
        )
        self.model = model or Config.get_model()

    # ── Model switching ──────────────────────────────────────
    def switch_model(self, model_id: str) -> None:
        self.model = model_id

    @property
    def context_window(self) -> int:
        return 128_000  # DeepSeek Flash context

    # ── Non-streaming convenience ────────────────────────────
    def create_completion(
        self,
        messages: list[dict],
        tools: Optional[list[dict]] = None,
        temperature: float = 0.2,
        max_tokens: int = 4096,
    ):
        gen = self.create_completion_stream(
            messages=messages, tools=tools,
            temperature=temperature, max_tokens=max_tokens,
        )
        try:
            while True:
                next(gen)
        except StopIteration as e:
            return e.value

    # ── Streaming (agent loop consumes this) ─────────────────
    def create_completion_stream(
        self,
        messages: list[dict],
        tools: Optional[list[dict]] = None,
        temperature: float = 0.2,
        max_tokens: int = 4096,
    ):
        """Yields ('text', delta) / ('usage', n); returns accumulated result."""
        api_kwargs = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "stream": True,
        }
        if tools:
            api_kwargs["tools"] = tools

        # Flash → thinking disabled (fast, decisive); Pro → optional thinking
        if "flash" in self.model:
            api_kwargs["extra_body"] = {"thinking": {"type": "disabled"}}
        elif Config.DEEPSEEK_THINKING:
            api_kwargs["extra_body"] = {
                "thinking": {"type": "enabled"},
                "reasoning_effort": Config.DEEPSEEK_THINKING,
            }

        response = self._client.chat.completions.create(**api_kwargs)

        content: str = ""
        tool_calls: list[dict] = []
        usage_total: int = 0

        for chunk in response:
            if chunk.choices and chunk.choices[0].delta:
                delta = chunk.choices[0].delta
                if delta.content:
                    content += delta.content
                    yield ("text", delta.content)
                if delta.tool_calls:
                    for tc in delta.tool_calls:
                        idx = tc.index
                        while len(tool_calls) <= idx:
                            tool_calls.append({"id": "", "function": {"name": "", "arguments": ""}})
                        if tc.id:
                            tool_calls[idx]["id"] = tc.id
                        if tc.function:
                            if tc.function.name:
                                tool_calls[idx]["function"]["name"] += tc.function.name
                            if tc.function.arguments:
                                tool_calls[idx]["function"]["arguments"] += tc.function.arguments
            if getattr(chunk, "usage", None):
                usage_total = chunk.usage.total_tokens
                yield ("usage", usage_total)

        return _StreamResult(content=content, tool_calls_data=tool_calls,
                             usage_total=usage_total)


# ── Accumulator result (mimics ChatCompletion) ──────────────
class _StreamResult:
    def __init__(self, content: str, tool_calls_data: list[dict], usage_total: int):
        self._content = content
        self._tool_calls_data = tool_calls_data
        self._usage_total = usage_total

    @property
    def usage(self):
        return _Usage(self._usage_total) if self._usage_total > 0 else None

    @property
    def choices(self):
        return [_Choice(self._content, self._tool_calls_data)]


class _Usage:
    def __init__(self, total: int):
        self.total_tokens = total
        self.prompt_tokens = 0
        self.completion_tokens = total


class _Message:
    def __init__(self, content: str, tool_calls_data: list[dict]):
        self.content = content
        self.tool_calls = [_ToolCall(d) for d in tool_calls_data]


class _ToolCall:
    def __init__(self, data: dict):
        self.id = data.get("id", "")
        self.type = "function"
        self.function = _Function(data.get("function", {}))


class _Function:
    def __init__(self, data: dict):
        self.name = data.get("name", "")
        self.arguments = data.get("arguments", "")


class _Choice:
    def __init__(self, content: str, tool_calls_data: list[dict]):
        self.message = _Message(content, tool_calls_data)
