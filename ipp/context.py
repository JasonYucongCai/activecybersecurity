"""
IPP — context.py : progressive context management
=================================================
Three-level compaction strategy (from Codex Local):

    Level 1 — preventive  : truncate stale tool results (>300 chars)
    Level 2 — compact     : keep system + recent N, drop middle pairs
    Level 3 — emergency   : keep system + last 8, inject compaction note

Token estimation uses a hybrid strategy: try tiktoken (cl100k_base),
fall back to chars/4. The system prompt is NEVER removed (identity +
behavior constraints).
"""

from __future__ import annotations

import logging
from typing import List, Optional

logger = logging.getLogger("ipp.context")


def estimate_tokens(text: str) -> int:
    """Hybrid token estimator: tiktoken if available, else chars/4."""
    try:
        import tiktoken
        enc = tiktoken.get_encoding("cl100k_base")
        return len(enc.encode(text or ""))
    except Exception:
        return len(text or "") // 4


class ContextSummarizer:
    def __init__(self, max_context: int = 128_000,
                 level1_chars: int = 150_000,
                 keep_last: int = 15):
        self.max_context = max_context
        self.level1_chars = level1_chars
        self.keep_last = keep_last

    # ── Budget checks ────────────────────────────────────────
    def context_remaining(self, messages: List[dict]) -> int:
        total = sum(estimate_tokens(str(m.get("content", ""))) for m in messages)
        return max(0, self.max_context - total)

    def needs_compaction(self, messages: List[dict]) -> bool:
        return self.context_remaining(messages) < self.max_context * 0.25

    # ── Level 1: preventive truncation of stale tool results ─
    def truncate_old_tool_results(self, messages: List[dict],
                                  limit: int = 300) -> int:
        count = 0
        for m in messages[:-self.keep_last]:
            if m.get("role") == "tool":
                content = str(m.get("content", ""))
                if len(content) > limit:
                    m["content"] = content[:limit] + "...[truncated]"
                    count += 1
        return count

    # ── Main compaction (Level 2 / Level 3) ─────────────────
    def compact(self, messages: List[dict], keep_last: Optional[int] = None,
                emergency: bool = False) -> List[dict]:
        keep_last = keep_last or self.keep_last
        if emergency:
            keep_last = 8

        if len(messages) <= keep_last + 4:
            return messages

        system = messages[0] if messages[0].get("role") == "system" else None
        recent = messages[-keep_last:]
        old = messages[1:-keep_last] if system else messages[:-keep_last]

        if len(old) < 3:
            return messages

        # Summarize old messages into a compact note
        parts = []
        for m in old:
            role = m.get("role")
            content = str(m.get("content", ""))[:200]
            if role == "user":
                parts.append(f"User: {content}")
            elif role == "assistant" and m.get("tool_calls"):
                names = [tc.get("function", {}).get("name", "?")
                         for tc in m["tool_calls"]]
                parts.append(f"Agent used: {', '.join(names)}")
            elif role == "tool":
                parts.append(f"Tool: {content[:80]}")
            elif role == "assistant":
                parts.append(f"Agent: {content[:100]}")

        note = ("[CONTEXT COMPACTED: %d messages summarized] " % len(old)
                + " | ".join(parts[-25:]))

        new_messages: List[dict] = []
        if system:
            new_messages.append({"role": "system",
                                 "content": system["content"] + "\n\n" + note})
        else:
            new_messages.append({"role": "system", "content": note})
        new_messages.extend(recent)
        return new_messages

    def summarize(self, messages: List[dict]) -> dict:
        """Return a summary of the current context state."""
        return {
            "messages": len(messages),
            "tokens_used": sum(estimate_tokens(str(m.get("content", "")))
                               for m in messages),
            "remaining": self.context_remaining(messages),
            "needs_compaction": self.needs_compaction(messages),
        }
