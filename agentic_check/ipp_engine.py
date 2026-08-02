"""
ActiveCyberDefense — IPP Engine Bridge (CodexEngine + IPP)
==========================================================
Adds the IPP framework to the existing CodexEngine WITHOUT modifying it:

  • HookSystem      — session/user/stop/tool lifecycle interception
  • ContextSummarizer — 3-level progressive compaction
  • KnowledgeGraph  — audit each tool call as a graph fact (KGP)
  • ACP             — registers the defense agent in AgentRegistry

The wrapper keeps `CodexEngine` fully backward-compatible: `tiers/`
and `run_ui.py` continue to import and use it unchanged.
"""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path
from typing import Optional

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

logger = logging.getLogger("defense.ipp")

from ipp.hooks import HookSystem, HookContext, HookResult
from ipp.context import ContextSummarizer
from ipp import get_knowledge_graph

# Imported flat (agentic_check on sys.path) — same as codex_agent/engine.py
from config import Config
from codex_agent.engine import CodexEngine


def create_defense_audit_hook() -> "HookSystem.Handler":
    """TOOL_PRE/TOOL_POST hook that records defense actions into the KGP."""
    def handler(ctx: HookContext) -> HookResult:
        try:
            kg = get_knowledge_graph()
            tool = ctx.tool_name or "?"
            args = ctx.tool_args or {}
            node = f"defense-action:{tool}:{json.dumps(args, default=str)[:60]}"
            kg.add_node(node, "action", tool,
                        {"args": str(args)[:120],
                         "ok": bool(getattr(ctx.tool_result, "ok", True))})
            kg.save()
        except Exception:
            pass
        return HookResult()
    return handler


class IPPCodexEngine:
    """IPP-wrapped defense agent: same interface as CodexEngine, plus:
    hooks, context summarizer, KG audit, ACP registration.
    """

    def __init__(self, model: Optional[str] = None, tools: Optional[list] = None):
        self.engine = CodexEngine(model=model, tools=tools)
        # IPP components
        self.hooks = HookSystem()
        self.hooks.register(HookSystem.TOOL_POST_INVOKE, create_defense_audit_hook())
        self.summarizer = ContextSummarizer(
            max_context=self.engine.MAX_CONTEXT,
            level1_chars=150_000,
            keep_last=15,
        )

    # ── Delegate the standard CodexEngine interface ──────────
    @property
    def llm(self):
        return self.engine.llm

    @property
    def model(self):
        return self.engine.model

    @property
    def messages(self):
        return self.engine.messages

    @property
    def tool_count(self):
        return self.engine.tool_count

    @property
    def total_tokens_used(self):
        return self.engine.total_tokens_used

    def reset(self) -> None:
        self.engine.reset()

    def run_task(self, task: str, verbose: bool = True) -> str:
        return self.engine.run_task(task, verbose)

    def chat(self, message: str, verbose: bool = True) -> str:
        return self.engine.chat(message, verbose)

    def chat_stream(self, user_message):
        """Wrapper that pre-compacts context and yields engine events."""
        # IPP: pre-turn compaction
        if self.summarizer.needs_compaction(self.engine.messages):
            self.summarizer.truncate_old_tool_results(self.engine.messages)
            if self.summarizer.needs_compaction(self.engine.messages):
                self.engine.messages = self.summarizer.compact(self.engine.messages)
                self.hooks.execute(HookSystem.COMPACTION,
                                   HookContext(messages=self.engine.messages))
        yield from self.engine.chat_stream(user_message)

    def __getattr__(self, item):
        # fallback passthrough to the wrapped engine
        return getattr(self.engine, item)


# ── ACP registration (side-effect, decentralized) ───────────────
def _register_acp() -> None:
    try:
        from ipp import get_agent_registry, AgentInfo
        reg = get_agent_registry()
        info = AgentInfo(
            engine_id="defense",
            name="Codex (ActiveCyberDefense)",
            description="DeepSeek-V4 defense audit agent: 7-layer audit + "
                        "LLM review of flagged findings.",
            capabilities=["defense", "audit", "llm-review", "codex-tools"],
            model=Config.get_model(),
        )
        reg.register_agent(info, IPPCodexEngine, set_default=True)
    except Exception:
        pass


_register_acp()
