"""Kali tool access layer for the agent loops.

Bridges the agent tool schema to the in-process `kali_win_core` module
(`_subsystem/kali_win_core/python/kali_core.py`) and the 16 tool categories
under `_tools`. No HTTP server is used.
"""

from __future__ import annotations

import json
import shlex
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
CORE_PYTHON_DIR = REPO_ROOT / "_subsystem" / "kali_win_core" / "python"
if str(CORE_PYTHON_DIR) not in sys.path:
    sys.path.insert(0, str(CORE_PYTHON_DIR))
import kali_core  # noqa: E402

MAX_OUTPUT_CHARS = 12000


def _clip(text: str, limit: int = MAX_OUTPUT_CHARS) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n... [truncated {len(text) - limit} chars]"


def list_categories() -> list[dict[str, Any]]:
    """Return the 16 `_tools` categories with live tool counts."""
    payload = kali_core.categories_payload()
    return payload.get("categories", [])


def list_tools(category: str | None = None, search: str | None = None, available_only: bool = True, limit: int = 80) -> dict[str, Any]:
    """Search the Kali tool inventory (mapped to `_tools` categories)."""
    payload = kali_core.get_tools(category=category, search=search, available_only=available_only)
    tools = payload.get("tools", [])
    total = payload.get("total", len(tools))
    trimmed = [
        {
            "name": tool.get("name"),
            "package": tool.get("package"),
            "command": tool.get("command"),
            "categories": tool.get("category_ids", []),
            "available": tool.get("available"),
            "installed": tool.get("installed"),
            "description": tool.get("comment"),
        }
        for tool in tools[: max(1, int(limit))]
    ]
    return {"total": total, "returned": len(trimmed), "tools": trimmed}


def _find_tool(identifier: str) -> dict[str, Any]:
    name = identifier.strip().lower()
    if not name:
        raise ValueError("tool identifier is empty")
    inventory = kali_core.get_inventory()
    tools = inventory.get("tools", [])
    for tool in tools:
        candidates = {
            str(tool.get("name", "")).lower(),
            str(tool.get("package", "")).lower(),
            str(tool.get("id", "")).lower(),
            Path(str(tool.get("command") or "")).name.lower(),
        }
        if name in candidates:
            if tool.get("available"):
                return tool
            raise ValueError(f"Tool '{tool.get('name')}' is not available in Kali (package '{tool.get('package')}' is not installed).")
    raise ValueError(f"Unknown Kali tool '{identifier}'. Use list_kali_tools to discover available tools.")


def run_tool(tool: str, arguments: str = "", timeout: float = 120.0) -> dict[str, Any]:
    """Run a Kali tool from `_tools` inside the Kali WSL distribution."""
    entry = _find_tool(tool)
    command = str(entry.get("command") or "").strip()
    if not command:
        raise ValueError(f"Tool '{entry.get('name')}' has no resolved executable path.")
    args = shlex.split(arguments) if arguments.strip() else []
    result = kali_core.run_command([command, *args], timeout=max(1.0, min(float(timeout), 300.0)))
    stdout = str(result.get("stdout") or "")
    stderr = str(result.get("stderr") or "")
    return {
        "tool": entry.get("name"),
        "package": entry.get("package"),
        "argv": [command, *args],
        "exit_code": result.get("exit_code"),
        "truncated": result.get("truncated", False),
        "stdout": _clip(stdout),
        "stderr": _clip(stderr),
    }


def run_shell(command: str, timeout: float = 120.0) -> dict[str, Any]:
    """Run a shell command inside Kali via `/bin/sh -c`."""
    if not command.strip():
        raise ValueError("command is empty")
    result = kali_core.run_command(["/bin/sh", "-c", command], timeout=max(1.0, min(float(timeout), 300.0)))
    return {
        "command": command,
        "exit_code": result.get("exit_code"),
        "truncated": result.get("truncated", False),
        "stdout": _clip(str(result.get("stdout") or "")),
        "stderr": _clip(str(result.get("stderr") or "")),
    }


# --------------------------------------------------------------------------
# OpenAI function-calling tool definitions
# --------------------------------------------------------------------------

OPENAI_TOOLS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "list_kali_tools",
            "description": (
                "List or search the available Kali tools from the _tools categories (16 MITRE-aligned "
                "categories). Returns tool name, package, resolved command and categories."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "category": {"type": "string", "description": "Optional _tools category id, e.g. 01_reconnaissance or 09_discovery."},
                    "search": {"type": "string", "description": "Optional free-text filter on name/package/command/description."},
                    "available_only": {"type": "boolean", "description": "Only return tools currently available in Kali (default true)."},
                    "limit": {"type": "integer", "description": "Maximum tools to return (default 80)."},
                },
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_kali_tool",
            "description": (
                "Run an available Kali tool (from the _tools inventory) inside the Kali WSL distribution. "
                "Use list_kali_tools first to discover tool names. Only use against authorized targets."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "tool": {"type": "string", "description": "Tool name, package name or category-mapped tool id, e.g. nmap, sqlmap, nikto."},
                    "arguments": {"type": "string", "description": "Command-line arguments for the tool, e.g. '-sV 127.0.0.1'."},
                    "timeout": {"type": "number", "description": "Timeout in seconds (1-300, default 120)."},
                },
                "required": ["tool"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_kali_command",
            "description": (
                "Run an explicit shell command inside Kali with /bin/sh -c. Use for pipelines or commands "
                "not exposed as a single _tools entry. Only use against authorized targets."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "command": {"type": "string", "description": "Shell command to run inside Kali."},
                    "timeout": {"type": "number", "description": "Timeout in seconds (1-300, default 120)."},
                },
                "required": ["command"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_kali_categories",
            "description": "List the 16 _tools Kali categories with total/available/installed tool counts.",
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
]


def dispatch(tool_name: str, arguments: dict[str, Any]) -> str:
    """Execute a tool call by name and return a JSON string result."""
    try:
        if tool_name == "list_kali_tools":
            payload = list_tools(
                category=arguments.get("category"),
                search=arguments.get("search"),
                available_only=bool(arguments.get("available_only", True)),
                limit=int(arguments.get("limit", 80) or 80),
            )
        elif tool_name == "run_kali_tool":
            payload = run_tool(
                str(arguments.get("tool", "")),
                str(arguments.get("arguments", "") or ""),
                float(arguments.get("timeout", 120.0) or 120.0),
            )
        elif tool_name == "run_kali_command":
            payload = run_shell(str(arguments.get("command", "") or ""), float(arguments.get("timeout", 120.0) or 120.0))
        elif tool_name == "list_kali_categories":
            payload = {"categories": list_categories()}
        else:
            payload = {"error": f"Unknown tool '{tool_name}'"}
    except Exception as exc:  # noqa: BLE001
        payload = {"error": str(exc), "tool": tool_name}
    return json.dumps(payload, ensure_ascii=False)
