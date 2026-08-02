"""
ActiveCyberDefense — Codex Tools as IPP BaseTools
=================================================
Wraps the 19 flat codex tool functions as IPP `BaseTool` subclasses,
registered in the shared `ToolRegistry` (side-effect on import).

The flat implementations (tools.py) remain the compute layer; each
BaseTool routes its `invoke` to the matching flat function so nothing
else in the platform needs to change.

Dangerous tools (shell_command, write_file, apply_patch) declare
`requires_approval=True` — the prepare stage gates execution.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List

from ipp.pipeline import BaseTool, ToolContext, ToolResult, PreparedInvocation

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))  # agentic_check on path → flat imports work


def _flat_tools():
    """Lazy access to the flat codex tool definitions — imported directly
    from codex_tool.tools to avoid the `tools` bridge circular import."""
    from codex_tool.tools import TOOLS, TOOL_MAP
    return TOOLS, TOOL_MAP


def _text_result(text: str) -> ToolResult:
    """Wrap a flat string result into an IPP ToolResult."""
    lowered = text[:200].lower()
    if lowered.startswith("[error]") or lowered.startswith("[denied]"):
        return ToolResult.fail(text)
    return ToolResult.ok(content=text)


def _schema_for(name: str) -> dict:
    TOOLS, _ = _flat_tools()
    for t in TOOLS:
        if t.get("function", {}).get("name") == name:
            return t
    return {"type": "function", "function": {"name": name}}


class ShellCommandTool(BaseTool):
    tool_name = "shell_command"
    tool_reference_name = "runInTerminal"
    requires_approval = True
    tool_schema = _schema_for("shell_command")

    async def prepare_invocation(self, args, ctx):
        if not ctx.user_approved:
            return PreparedInvocation(
                approved=False, cancelled=True,
                message="'shell_command' needs user approval (host command execution)",
            )
        return PreparedInvocation(approved=True)

    async def invoke(self, args, ctx):
        from tools import tool_shell_command
        return _text_result(tool_shell_command(
            args.get("command", ""), args.get("cwd", ""), args.get("env")))


class ReadFileTool(BaseTool):
    tool_name = "read_file"
    tool_reference_name = "readFile"
    tool_schema = _schema_for("read_file")

    async def invoke(self, args, ctx):
        from tools import tool_read_file
        return _text_result(tool_read_file(
            args.get("path", ""), args.get("start_line"), args.get("end_line")))


class WriteFileTool(BaseTool):
    tool_name = "write_file"
    tool_reference_name = "createFile"
    requires_approval = True
    tool_schema = _schema_for("write_file")

    async def prepare_invocation(self, args, ctx):
        if not ctx.user_approved:
            return PreparedInvocation(
                approved=False, cancelled=True,
                message="'write_file' needs user approval (file modification)",
            )
        return PreparedInvocation(approved=True)

    async def invoke(self, args, ctx):
        from tools import tool_write_file
        return _text_result(tool_write_file(args.get("path", ""),
                                            args.get("content", "")))


class ListDirectoryTool(BaseTool):
    tool_name = "list_directory"
    tool_reference_name = "listDir"
    tool_schema = _schema_for("list_directory")

    async def invoke(self, args, ctx):
        from tools import tool_list_directory
        return _text_result(tool_list_directory(args.get("path", ""),
                                                args.get("show_hidden", False)))


class SearchFilesTool(BaseTool):
    tool_name = "search_files"
    tool_reference_name = "fileSearch"
    tool_schema = _schema_for("search_files")

    async def invoke(self, args, ctx):
        from tools import tool_search_files
        return _text_result(tool_search_files(args.get("pattern", "")))


class GrepSearchTool(BaseTool):
    tool_name = "grep_search"
    tool_reference_name = "textSearch"
    tool_schema = _schema_for("grep_search")

    async def invoke(self, args, ctx):
        from tools import tool_grep_search
        return _text_result(tool_grep_search(
            args.get("query", ""), args.get("include_pattern", ""),
            args.get("context_lines", 0), args.get("max_matches", 30)))


class ApplyPatchTool(BaseTool):
    tool_name = "apply_patch"
    tool_reference_name = "applyPatch"
    requires_approval = True
    tool_schema = _schema_for("apply_patch")

    async def prepare_invocation(self, args, ctx):
        if not ctx.user_approved:
            return PreparedInvocation(
                approved=False, cancelled=True,
                message="'apply_patch' needs user approval (file modification)",
            )
        return PreparedInvocation(approved=True)

    async def invoke(self, args, ctx):
        from tools import tool_apply_patch
        return _text_result(tool_apply_patch(
            args.get("target_file", ""), args.get("patch_content", ""),
            args.get("description", "")))


class ViewImageTool(BaseTool):
    tool_name = "view_image"
    tool_reference_name = "viewImage"
    tool_schema = _schema_for("view_image")

    async def invoke(self, args, ctx):
        from tools import tool_view_image
        return _text_result(tool_view_image(args.get("path", "")))


class CurrentTimeTool(BaseTool):
    tool_name = "current_time"
    tool_reference_name = "currentTime"
    tool_schema = _schema_for("current_time")

    async def invoke(self, args, ctx):
        from tools import tool_current_time
        return _text_result(tool_current_time())


class PlanTool(BaseTool):
    tool_name = "plan"
    tool_reference_name = "plan"
    tool_schema = _schema_for("plan")

    async def invoke(self, args, ctx):
        from tools import tool_plan
        return _text_result(tool_plan(args.get("title", ""),
                                      args.get("steps", [])))


class RequestUserInputTool(BaseTool):
    tool_name = "request_user_input"
    tool_reference_name = "requestUserInput"
    tool_schema = _schema_for("request_user_input")

    async def invoke(self, args, ctx):
        from tools import tool_request_user_input
        return _text_result(tool_request_user_input(
            args.get("question", ""), args.get("choices", []),
            args.get("default", "")))


class SpawnAgentTool(BaseTool):
    tool_name = "spawn_agent"
    tool_reference_name = "spawnAgent"
    tool_schema = _schema_for("spawn_agent")

    async def invoke(self, args, ctx):
        from tools import tool_spawn_agent
        return _text_result(tool_spawn_agent(
            args.get("name", ""), args.get("task", ""),
            args.get("context", "")))


class WaitAgentTool(BaseTool):
    tool_name = "wait_agent"
    tool_reference_name = "waitAgent"
    tool_schema = _schema_for("wait_agent")

    async def invoke(self, args, ctx):
        from tools import tool_wait_agent
        return _text_result(tool_wait_agent(
            args.get("agent_id", ""), args.get("timeout_seconds", 120)))


class ListAgentsTool(BaseTool):
    tool_name = "list_agents"
    tool_reference_name = "listAgents"
    tool_schema = _schema_for("list_agents")

    async def invoke(self, args, ctx):
        from tools import tool_list_agents
        return _text_result(tool_list_agents())


class CancelAgentTool(BaseTool):
    tool_name = "cancel_agent"
    tool_reference_name = "cancelAgent"
    tool_schema = _schema_for("cancel_agent")

    async def invoke(self, args, ctx):
        from tools import tool_cancel_agent
        return _text_result(tool_cancel_agent(args.get("agent_id", "")))


class SendNotificationTool(BaseTool):
    tool_name = "send_notification"
    tool_reference_name = "sendNotification"
    tool_schema = _schema_for("send_notification")

    async def invoke(self, args, ctx):
        from tools import tool_send_notification
        return _text_result(tool_send_notification(
            args.get("title", ""), args.get("message", ""),
            args.get("priority", 0), args.get("url", ""), args.get("sound", "")))


class MemoryReadTool(BaseTool):
    tool_name = "memory_read"
    tool_reference_name = "memoryRead"
    tool_schema = _schema_for("memory_read")

    async def invoke(self, args, ctx):
        from tools import tool_memory_read
        return _text_result(tool_memory_read(
            args.get("key", "*"), args.get("default_value", "")))


class MemoryWriteTool(BaseTool):
    tool_name = "memory_write"
    tool_reference_name = "memoryWrite"
    tool_schema = _schema_for("memory_write")

    async def invoke(self, args, ctx):
        from tools import tool_memory_write
        return _text_result(tool_memory_write(
            args.get("key", ""), args.get("value", ""),
            args.get("ttl_seconds", 0), args.get("tags")))


class WebSearchTool(BaseTool):
    tool_name = "web_search"
    tool_reference_name = "webSearch"
    tool_schema = _schema_for("web_search")

    async def invoke(self, args, ctx):
        from tools import tool_web_search
        return _text_result(tool_web_search(
            args.get("query", ""), args.get("max_results", 3),
            args.get("search_mode", "auto")))


# ════════════════════════════════════════════════════════════════
# Side-effect registration — instantiate once on import
# ════════════════════════════════════════════════════════════════

_REGISTERED = (
    ShellCommandTool(), ReadFileTool(), WriteFileTool(),
    ListDirectoryTool(), SearchFilesTool(), GrepSearchTool(), ApplyPatchTool(),
    ViewImageTool(), CurrentTimeTool(), PlanTool(), RequestUserInputTool(),
    SpawnAgentTool(), WaitAgentTool(), ListAgentsTool(), CancelAgentTool(),
    SendNotificationTool(), MemoryReadTool(), MemoryWriteTool(), WebSearchTool(),
)


def register_all() -> int:
    """Explicit (idempotent) re-registration; returns tool count."""
    from ipp.registries import get_tool_registry
    reg = get_tool_registry()
    for t in _REGISTERED:
        reg.register(t)
    return len(_REGISTERED)
