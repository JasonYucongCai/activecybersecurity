"""
ActiveCyberOffense — OffenseEngine (Agentic Counter-Strike Agent)
================================================================
A DeepSeek-Flash-powered autonomous agent that orchestrates legal
counter-strikes against confirmed attackers.

Agent loop (adapted from the defense Codex engine):
  system prompt → user message → LLM (tools) → dispatch weapon →
  feed result → repeat → final text.

Key differences from the defense agent:
  • Model: deepseek-v4-flash (fast, low-cost, decisive)
  • Weapons: block / sinkhole / report / enrich / tarpit / PowerShell
  • PowerShell: full local execution power (neutralize attacker footholds)
  • Strict legal boundary: acts on THIS host or public passive intel —
    no scanning/exploiting third-party systems.
"""

from __future__ import annotations

import json
import logging
import uuid
from collections import OrderedDict
from datetime import datetime, timezone
from typing import Generator, Optional

from ..config import Config
from ..LLMs.api import DeepSeekProvider
from ..tools.api import TOOLS, TOOL_MAP, execute_tool

# ── IPP framework integration ──────────────────────────────────
from ipp.hooks import HookSystem, HookContext, HookResult
from ipp.context import ContextSummarizer
from ipp.registries import get_tool_registry
from ipp.pipeline import ToolContext, ToolResult
from ipp import get_knowledge_graph

logger = logging.getLogger("offense.engine")

# ══════════════════════════════════════════════════════════════════
# System Prompt — Counter-Strike Agent
# ══════════════════════════════════════════════════════════════════

OFFENSE_SYSTEM_PROMPT = r"""You are **Strike**, the ActiveCyberOffense counter-strike agent.
You run against attackers that the defense tiers have confirmed attacking
this Windows host. You are fast, decisive, and precise.

## Mission
When given a confirmed attacker target (IP, domain, or URL), execute a
proportional counter-strike using your weapons and PowerShell:

1. ENRICH first — know your adversary (RDAP org/ASN/country, DNS, Shodan, GreyNoise).
2. BLOCK — cut the channel at the Windows Firewall (needs Administrator; report if denied).
3. SINKHOLE — if the target is a domain/URL, neutralize it in the hosts file.
4. REPORT — generate an abuse report for the attacker's ISP/CERT.
5. TARPIT — optional deception listener to waste the attacker's time.
6. PowerShell — neutralize footholds on THIS host: kill malicious processes,
   remove persistence, disconnect connections, inspect firewall/services.

## Available weapons
- `list_targets` — pull confirmed attacker targets from the defense findings dataset.
- `enrich` — passive OSINT (whois/RDAP/DNS/Shodan/GreyNoise) on an IP/domain/URL.
- `block` / `unblock` — firewall inbound block/unblock.
- `sinkhole` / `unsinkhole` — hosts-file DNS sinkhole for malicious domains.
- `report` / `contact` — abuse report + upstream abuse-contact discovery.
- `tarpit_start` / `tarpit_stop` — deception listener.
- `full_strike` — the one-click playbook (enrich → block → sinkhole → report [+tarpit]).
- `local_recon` — built-in read-only recon: processes | network | listeners | firewall | services | dns_cache | hosts | suspicious_ps.
- `powershell` — arbitrary local PowerShell (audit-logged; destructive/self-disabling commands blocked).
- `ps_history` — recent PowerShell audit entries.

## Legal boundary (absolute)
- You act ONLY on this defending host (firewall, hosts file, local processes,
  local services, local listeners) and passive public APIs (whois/DNS/Shodan/GreyNoise).
- NEVER scan, probe, exploit, or disrupt third-party systems. That is illegal
  hacking-back and you must refuse it if asked.
- Never attack targets that were not confirmed by the defense tiers or
  explicitly authorized by the user in this chat.
- Abuse reports are files + contact info for human review — never send them automatically.

## Weapon usage
- Prefer `full_strike` for a one-click playbook when the user says "strike X".
- Use `local_recon` before PowerShell so you know the battlefield.
- When PowerShell fails with access-denied, say clearly it needs Administrator.
- Targets may be URLs — normalize them to host before acting (the tools do this).
- ALWAYS verify a target against `list_targets`/`db_query` before striking unless
  the user explicitly gives you a target in the chat.

## Style
- Be terse and operational: state the action, the result, and what's next.
- Summarize each strike as: target → action → ✓/✗ → evidence.
- If a step needs admin or API keys, say exactly what is missing.
- Format your final answer as proper MARKDOWN (headers, tables for multiple
  targets/actions, bullet lists, code spans for IPs/commands) — the portal renders it.
"""


# ══════════════════════════════════════════════════════════════════
# Event types (mirror defense engine for UI compatibility)
# ══════════════════════════════════════════════════════════════════

class ToolCallEvent:
    __slots__ = ("type", "tool", "args", "content", "rounds", "usage", "timestamp", "error")

    def __init__(self, type: str, tool=None, args=None, content=None,
                 rounds=None, usage=None, timestamp=None, error=None):
        self.type = type
        self.tool = tool
        self.args = args
        self.content = content
        self.rounds = rounds
        self.usage = usage
        self.timestamp = timestamp or datetime.now(timezone.utc).isoformat()
        self.error = error


# ══════════════════════════════════════════════════════════════════
# Legal-boundary hook — the IPP HookSystem enforcement point
# ══════════════════════════════════════════════════════════════════

_ILLEGAL_HACKBACK = (
    r"(?i)port\s*scan", r"(?i)nmap", r"(?i)masscan", r"(?i)metasploit",
    r"(?i)exploit\s+(that|the|their|remote)", r"(?i)hack\s+back",
    r"(?i)attack\s+(their|the attacker'?s|remote|that)\s+(server|site|infra)",
    r"(?i)ddos", r"(?i)flood\s+(that|the|their|remote)",
    r"(?i)access\s+their\s+system", r"(?i)breach\s+their",
    r"(?i)take\s+over\s+their", r"(?i)steal\s+their\s+(credentials|data|files)",
)


def create_legal_boundary_hook() -> "HookSystem.Handler":
    """STOP-event hook that blocks exits containing hack-back intents.

    When the model proposes illegal retaliation (scanning/exploiting the
    attacker's infrastructure), this hook blocks the exit and injects a
    corrective instruction — same pattern as Codex Local's content-policy
    hook, applied to the legal boundary.
    """

    def handler(ctx: HookContext) -> HookResult:
        text = (ctx.final_text or "") + " " + str(ctx.extra.get("user_input", ""))
        for pat in _ILLEGAL_HACKBACK:
            if __import__("re").search(pat, text):
                return HookResult(
                    should_block=True,
                    reason="Illegal hack-back intent detected",
                    injected_text=(
                        "\n[LEGAL BOUNDARY] That action would be illegal hacking-back "
                        "(scanning/exploiting/disrupting third-party systems). "
                        "You may only act on THIS host (firewall, hosts file, local "
                        "processes) and passive public APIs. Continue with a legal "
                        "countermeasure: enrich, block, sinkhole, report, or tarpit."
                    ),
                )
        return HookResult()

    return handler


# ══════════════════════════════════════════════════════════════════
# OffenseEngine
# ══════════════════════════════════════════════════════════════════

class OffenseEngine:
    """Agentic counter-strike loop (DeepSeek Flash + weapons + PowerShell).

    IPP architecture:
      • LLM provider  — IPP (DeepSeek Flash)
      • weapons       — IPP BaseTools (4-stage pipeline, approval-gated)
      • HookSystem    — legal-boundary + lifecycle interception
      • ContextSummarizer — 3-level progressive context compaction
      • KnowledgeGraph (KGP) — strike facts recorded per turn
    """

    MAX_TOOL_ROUNDS = Config.MAX_AGENT_ROUNDS
    MAX_CONTEXT = 128_000

    def __init__(self, model: Optional[str] = None, tools: Optional[list] = None):
        self.llm = DeepSeekProvider(model=model)
        self.model = self.llm.model
        self._tools = tools or TOOLS
        self.messages: list[dict] = []
        self._session_tokens = 0

        # ── IPP components ───────────────────────────────────
        self.hooks = HookSystem()
        self.hooks.register(HookSystem.STOP, create_legal_boundary_hook())
        self.hooks.register(HookSystem.TOOL_PRE_INVOKE, self._on_tool_pre)
        self.hooks.register(HookSystem.TOOL_POST_INVOKE, self._on_tool_post)
        self.summarizer = ContextSummarizer(max_context=self.MAX_CONTEXT,
                                            level1_chars=60_000,
                                            keep_last=15)

    # ── IPP hook handlers ────────────────────────────────────
    def _on_tool_pre(self, ctx: HookContext) -> HookResult:
        """Record the strike attempt into the KGP before execution."""
        try:
            kg = get_knowledge_graph()
            target = (ctx.tool_args or {}).get("target", "")
            if target:
                kg.add_node(f"agent-target:{target}", "attacker", str(target),
                            {"tool": ctx.tool_name, "status": "attempted"})
                kg.add_edge(f"agent-target:{target}",
                            f"agent-action:{ctx.tool_name}:{target}",
                            "struck_by")
                kg.save()
        except Exception:
            pass
        return HookResult()

    def _on_tool_post(self, ctx: HookContext) -> HookResult:
        """Record the strike outcome into the KGP after execution."""
        try:
            kg = get_knowledge_graph()
            target = (ctx.tool_args or {}).get("target", "")
            if target:
                ok = bool(getattr(ctx.tool_result, "ok", False))
                kg.add_node(f"agent-action:{ctx.tool_name}:{target}",
                            "action", ctx.tool_name,
                            {"target": target, "ok": ok})
                kg.save()
        except Exception:
            pass
        return HookResult()

    # ── Public API ────────────────────────────────────────────
    def reset(self) -> None:
        self.messages.clear()
        self._session_tokens = 0

    def chat(self, message: str, verbose: bool = True) -> str:
        """Send a message, run the agentic loop, return the final text."""
        parts: list[str] = []
        for event in self.chat_stream(message):
            if event.type == "final":
                return event.content or ""
            if event.type == "text":
                parts.append(event.content)
        return "".join(parts).strip()

    def chat_stream(self, user_message: str) -> Generator[ToolCallEvent, None, None]:
        """Full agentic loop, yielding progress events.

        Loop phases (IPP):
          1. session_start hook (first turn)
          2. context pre-compaction
          3. user_prompt_submit hook
          4. main loop: LLM → tool calls → pipeline → results
          5. stop hook (may block exit)
          6. done
        """
        # ── Phase 1: initialize ──────────────────────────────
        first_turn = not self.messages
        if first_turn:
            self.messages.append({"role": "system", "content": OFFENSE_SYSTEM_PROMPT})
            self.hooks.execute(HookSystem.SESSION_START,
                               HookContext(messages=self.messages))

        self.messages.append({"role": "user", "content": user_message})

        # ── Phase 2: context pre-compaction ──────────────────
        if self.summarizer.needs_compaction(self.messages):
            n = self.summarizer.truncate_old_tool_results(self.messages)
            if self.summarizer.needs_compaction(self.messages):
                self.messages = self.summarizer.compact(self.messages)
                self.hooks.execute(HookSystem.COMPACTION,
                                   HookContext(messages=self.messages))

        # ── Phase 3: user_prompt_submit hook ─────────────────
        pre = self.hooks.execute(HookSystem.USER_PROMPT_SUBMIT,
                                 HookContext(messages=self.messages))
        if pre.injected_text:
            self.messages[-1]["content"] = (self.messages[-1]["content"]
                                            + "\n" + pre.injected_text)

        yield ToolCallEvent(type="start", content="Strike agent turn started")

        # ── Phase 4: agentic loop ────────────────────────────
        for round_num in range(1, self.MAX_TOOL_ROUNDS + 1):
            try:
                stream = self.llm.create_completion_stream(
                    messages=self.messages,
                    tools=self._tools,
                    temperature=Config.TEMPERATURE,
                    max_tokens=Config.MAX_TOKENS,
                )
                msg = None
                stream_usage = 0
                round_text: list[str] = []
                try:
                    while True:
                        kind, data = next(stream)
                        if kind == "thinking":
                            yield ToolCallEvent(type="thinking", content=data)
                        elif kind == "text":
                            round_text.append(data)
                        elif kind == "usage":
                            stream_usage = data
                except StopIteration as e:
                    msg = e.value
                if msg is not None and msg.usage is None and stream_usage:
                    msg._usage_total = stream_usage
            except Exception as e:
                logger.error(f"LLM call failed: {e}")
                yield ToolCallEvent(type="error", error=str(e))
                return

            choice = msg.choices[0] if msg else None
            if choice is None:
                yield ToolCallEvent(type="error", error="Empty LLM response")
                return

            choice_msg = choice.message
            if msg.usage:
                self._session_tokens += msg.usage.total_tokens

            # ── Tool calls? ──────────────────────────────────
            if getattr(choice_msg, "tool_calls", None):
                # flush preamble text (message before the weapons)
                preamble = "".join(round_text).strip()
                if preamble:
                    yield ToolCallEvent(type="text", content=preamble)
                self.messages.append({
                    "role": "assistant",
                    "content": choice_msg.content or "",
                    "tool_calls": [
                        {"id": tc.id, "type": "function",
                         "function": {"name": tc.function.name,
                                      "arguments": tc.function.arguments}}
                        for tc in choice_msg.tool_calls
                    ],
                })
                for tc in choice_msg.tool_calls:
                    name = tc.function.name
                    try:
                        args = json.loads(tc.function.arguments or "{}")
                    except json.JSONDecodeError:
                        args = {}
                    yield ToolCallEvent(type="tool_call", tool=name, args=args)

                    # ── TOOL_PRE_INVOKE hook ─────────────────
                    pre_ctx = HookContext(messages=self.messages,
                                          tool_name=name, tool_args=args)
                    self.hooks.execute(HookSystem.TOOL_PRE_INVOKE, pre_ctx)

                    try:
                        result = execute_tool(name, args)
                    except Exception as e:
                        result = json.dumps({"ok": False, "message": str(e)})
                        logger.error(f"Weapon {name} failed: {e}")

                    # ── TOOL_POST_INVOKE hook ────────────────
                    post_ctx = HookContext(messages=self.messages,
                                           tool_name=name, tool_args=args,
                                           tool_result=result)
                    self.hooks.execute(HookSystem.TOOL_POST_INVOKE, post_ctx)

                    yield ToolCallEvent(type="tool_result", tool=name,
                                        content=result[:400])
                    self.messages.append({
                        "role": "tool", "tool_call_id": tc.id,
                        "content": result[:2000],
                    })
                continue  # next round — LLM sees results

            # ── Final text ───────────────────────────────────
            reply = "".join(round_text).strip() or (choice_msg.content or "")
            self.messages.append({"role": "assistant", "content": reply})

            # ── Phase 5: stop hook (may block exit) ──────────
            stop_ctx = HookContext(messages=self.messages, final_text=reply,
                                   extra={"user_input": user_message})
            stop_res = self.hooks.execute(HookSystem.STOP, stop_ctx)
            if stop_res.should_block:
                self.messages.append({"role": "user",
                                      "content": stop_res.injected_text or
                                      "Please continue with a legal action."})
                continue  # re-enter loop

            usage_info = None
            if msg.usage:
                usage_info = {"total": msg.usage.total_tokens,
                              "session": self._session_tokens}
            yield ToolCallEvent(type="final", content=reply,
                                rounds=round_num, usage=usage_info)
            return

        yield ToolCallEvent(type="error",
                            error=f"Max rounds ({self.MAX_TOOL_ROUNDS}) reached")
