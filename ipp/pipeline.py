"""
IPP — pipeline.py : 4-stage tool lifecycle
==========================================
BaseTool abstracts every tool as an IPP whose transform is executed
through four independent stages, each exception-isolated:

    resolve  →  validate  →  prepare  →  invoke

  • resolve :  repair common LLM argument mistakes (idempotent)
  • validate:  schema/type checks → structured errors the LLM can
               parse and retry
  • prepare :  human confirmation for dangerous operations
               (approval short-circuit)
  • invoke  :  the actual side-effecting execution

Tools register themselves with the shared ToolRegistry via
__init_subclass__ (side-effect registration — no central config).
"""

from __future__ import annotations

import abc
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional

from .protocol import IPP, IPPInput, IPPOutput


@dataclass
class ToolContext:
    """Per-invocation context passed through the pipeline."""
    workspace_root: str = ""
    session_id: str = ""
    user_approved: bool = False      # set by prepare_invocation approval flow
    extra: Dict[str, Any] = field(default_factory=dict)

    def get(self, key: str, default: Any = None) -> Any:
        return self.extra.get(key, default)


@dataclass
class PreparedInvocation:
    """Result of prepare_invocation — may short-circuit execution."""
    approved: bool = True
    message: str = ""
    cancelled: bool = False


@dataclass
class ToolResult:
    """Structured tool outcome (IPP output for the tool transform)."""
    ok: bool = True
    content: str = ""
    error: str = ""
    data: Dict[str, Any] = field(default_factory=dict)
    meta: Dict[str, Any] = field(default_factory=dict)

    @staticmethod
    def ok(content: str = "", data: Optional[Dict] = None) -> "ToolResult":
        return ToolResult(ok=True, content=content, data=data or {})

    @staticmethod
    def fail(message: str, data: Optional[Dict] = None) -> "ToolResult":
        return ToolResult(ok=False, error=message, data=data or {})

    def __str__(self) -> str:
        if self.ok:
            return self.content or "[OK]"
        return f"[ERROR] {self.error}"


class BaseTool(IPP, abc.ABC):
    """Abstract tool: an IPP executed via the 4-stage pipeline.

    Subclasses declare `tool_name` + `tool_schema`; instantiation
    registers them in the shared ToolRegistry (side-effect).
    """

    tool_name: str = "base_tool"
    tool_reference_name: str = ""
    tool_schema: Optional[dict] = None
    deferred: bool = False            # second-round only (low-frequency)
    requires_approval: bool = False   # dangerous → prepare must confirm

    _registry = None  # set lazily to avoid import cycle

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        # auto-registration on first instantiation handled in __init__

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.name = self.tool_name
        self._register()

    def _register(self) -> None:
        from .registries import get_tool_registry
        get_tool_registry().register(self, deferred=self.deferred)

    # ── IPP interface: Φ = 4-stage pipeline ──────────────────
    def compute(self, inp: IPPInput) -> IPPOutput:
        ctx = inp.payload if isinstance(inp.payload, ToolContext) else ToolContext()
        result = self.execute(inp.meta.get("args", {}), ctx)
        return IPPOutput(ok=result.ok, payload=result.content, error=result.error)

    # ── 4-stage lifecycle ────────────────────────────────────
    async def resolve_input(self, args: Dict[str, Any], ctx: ToolContext) -> Dict[str, Any]:
        """Stage 1 — repair common argument mistakes (default: passthrough)."""
        return args

    async def validate_input(self, args: Dict[str, Any], ctx: ToolContext) -> List[str]:
        """Stage 2 — return a list of validation errors ([] == valid)."""
        return []

    async def prepare_invocation(self, args: Dict[str, Any], ctx: ToolContext) -> PreparedInvocation:
        """Stage 3 — approval gate for dangerous tools."""
        if self.requires_approval and not ctx.user_approved:
            return PreparedInvocation(
                approved=False, cancelled=True,
                message=f"'{self.tool_name}' requires user approval",
            )
        return PreparedInvocation(approved=True)

    @abc.abstractmethod
    async def invoke(self, args: Dict[str, Any], ctx: ToolContext) -> ToolResult:
        """Stage 4 — execution."""

    # ── Pipeline driver (synchronous + async) ────────────────
    def execute(self, args: Dict[str, Any], ctx: ToolContext) -> ToolResult:
        """Run the full pipeline. Every stage is exception-isolated."""
        import asyncio

        async def _run(initial_args: Dict[str, Any]):
            cur = initial_args
            try:
                cur = await self.resolve_input(cur, ctx)
            except Exception as e:
                return ToolResult.fail(f"resolve: {e}")

            try:
                errors = await self.validate_input(cur, ctx)
                if errors:
                    return ToolResult.fail(
                        "Validation failed: " + "; ".join(errors),
                        data={"validation_errors": errors},
                    )
            except Exception as e:
                return ToolResult.fail(f"validate: {e}")

            try:
                prep = await self.prepare_invocation(cur, ctx)
                if prep.cancelled:
                    return ToolResult.fail(f"Cancelled: {prep.message}")
                if not prep.approved:
                    return ToolResult.fail(f"Denied: {prep.message}")
            except Exception as e:
                return ToolResult.fail(f"prepare: {e}")

            try:
                result = await self.invoke(cur, ctx)
                if result is None:
                    return ToolResult.fail(f"{self.tool_name}: no result")
                return result
            except Exception as e:
                return ToolResult.fail(f"invoke: {self.tool_name} crashed: {e}")

        # The pipeline must work in BOTH synchronous and running-loop
        # contexts. Use a fresh loop per call (thread-safe, simple).
        try:
            import concurrent.futures
            try:
                loop = asyncio.get_event_loop()
            except RuntimeError:
                loop = None
            if loop is not None and loop.is_running():
                with concurrent.futures.ThreadPoolExecutor(1) as pool:
                    return pool.submit(lambda: asyncio.run(_run(args))).result()
            return asyncio.run(_run(args))
        except Exception as e:
            return ToolResult.fail(f"pipeline: {e}")

    # ── Convenience for simple synchronous tools ─────────────
    def invoke_sync(self, args: Dict[str, Any], ctx: ToolContext) -> ToolResult:
        """Override for tools whose body is trivially synchronous."""
        return ToolResult.fail("not implemented")
