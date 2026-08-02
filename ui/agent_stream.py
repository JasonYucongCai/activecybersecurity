"""
ui/agent_stream.py — Streaming agent jobs for the portals
=========================================================
Runs an agent's `chat_stream()` generator in a BACKGROUND THREAD and
buffers its ToolCallEvents so the portal frontends can POLL and render
the agent's live activity — tool calls (collapsible) + streaming text —
instead of a sudden final answer.

Both portals use the same endpoints:

    POST /api/agent/start   {"message": "..."}  → {"job_id": "..."}
    GET  /api/agent/events  ?job_id=...&since=N → {since, events, done, reply, error}

The job manager serializes events for the wire (truncating large tool
results) and accumulates the streaming reply.
"""

from __future__ import annotations

import json
import sys
import threading
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, Generator, List, Optional

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))


# ════════════════════════════════════════════════════════════════
# Event serialization
# ════════════════════════════════════════════════════════════════

def _truncate(text: str, limit: int) -> str:
    text = str(text or "")
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n…[+{len(text) - limit} chars]"


def serialize_event(ev: Any) -> Dict:
    """Convert a ToolCallEvent (defense or offense engine) to a wire dict."""
    d: Dict = {"type": getattr(ev, "type", "?"),
               "timestamp": getattr(ev, "timestamp", None)}
    tool = getattr(ev, "tool", None)
    if tool:
        d["tool"] = tool
    args = getattr(ev, "args", None)
    if args is not None:
        d["args"] = _truncate(json.dumps(args, default=str, ensure_ascii=True), 600)
    content = getattr(ev, "content", None)
    if content is not None:
        # text/thinking deltas must stay whole (they stream into the bubble);
        # tool results are truncated on the wire
        if getattr(ev, "type") in ("text", "thinking"):
            d["content"] = str(content)
        else:
            d["content"] = _truncate(str(content), 8000)
    err = getattr(ev, "error", None)
    if err:
        d["error"] = _truncate(str(err), 500)
    rounds = getattr(ev, "rounds", None)
    if rounds is not None:
        d["rounds"] = rounds
    usage = getattr(ev, "usage", None)
    if usage is not None:
        d["usage"] = usage
    return d


# ════════════════════════════════════════════════════════════════
# AgentJob — background consumer of the agent's event generator
# ════════════════════════════════════════════════════════════════

class AgentJob:
    """Consumes a chat_stream() generator in a background thread."""

    def __init__(self, gen_factory: Callable[[], Generator],
                 job_id: Optional[str] = None, max_events: int = 200):
        self.job_id = job_id or uuid.uuid4().hex[:12]
        self._max = max_events
        self._lock = threading.Lock()
        self.events: List[Dict] = []
        self.reply: str = ""
        self.done: bool = False
        self.error: Optional[str] = None
        self._thread = threading.Thread(
            target=self._consume, args=(gen_factory,), daemon=True)
        self._thread.start()

    def _consume(self, gen_factory: Callable[[], Generator]) -> None:
        try:
            gen = gen_factory()
            for ev in gen:
                if ev is None:
                    continue
                d = serialize_event(ev)
                with self._lock:
                    self.events.append(d)
                    if getattr(ev, "type") == "final" and getattr(ev, "content", None):
                        # complete final answer — the portals render this as the
                        # normal final message (outside the foldable process)
                        self.reply = str(ev.content)
                    elif getattr(ev, "type") == "text" and getattr(ev, "content", None):
                        self.reply += str(ev.content)
                    if len(self.events) > self._max:
                        self.events.pop(0)
        except Exception as e:  # never let the thread die silently
            with self._lock:
                self.error = str(e)
        finally:
            with self._lock:
                self.done = True

    def snapshot(self, since: int = 0) -> Dict:
        """Return new events since index + completion state (thread-safe)."""
        with self._lock:
            return {
                "since": len(self.events),
                "events": self.events[since:],
                "done": self.done,
                "reply": self.reply,
                "error": self.error,
            }


# ════════════════════════════════════════════════════════════════
# Manager — thread-safe registry with pruning
# ════════════════════════════════════════════════════════════════

class AgentJobManager:
    def __init__(self, max_jobs: int = 20):
        self._jobs: Dict[str, AgentJob] = {}
        self._lock = threading.Lock()
        self._max = max_jobs

    def start(self, gen_factory: Callable[[], Generator]) -> AgentJob:
        with self._lock:
            job = AgentJob(gen_factory)
            self._jobs[job.job_id] = job
            # prune completed jobs beyond capacity (keep newest)
            if len(self._jobs) > self._max:
                done_ids = [jid for jid, jb in self._jobs.items() if jb.done]
                for jid in done_ids[: len(self._jobs) - self._max]:
                    del self._jobs[jid]
            return job

    def get(self, job_id: str) -> Optional[AgentJob]:
        with self._lock:
            return self._jobs.get(job_id)


_manager = AgentJobManager()


def start(gen_factory: Callable[[], Generator]) -> AgentJob:
    return _manager.start(gen_factory)


def get(job_id: str) -> Optional[AgentJob]:
    return _manager.get(job_id)


# ════════════════════════════════════════════════════════════════
# Defense agent factory (lazy singleton engine)
#    Modeled on the offense portal's shared agent, but for the
#    defense CodexEngine — preserves conversation memory across
#    messages in the dashboard chat.
# ════════════════════════════════════════════════════════════════

_defense_engine: Dict[str, Any] = {"engine": None}


def _ensure_defense_engine():
    """Build (once) the shared defense IPPCodexEngine. Raises on no-config."""
    if _defense_engine["engine"] is None:
        ac = str(_PROJECT_ROOT / "agentic_check")
        if ac not in sys.path:
            sys.path.insert(0, ac)
        # Portal mode: no human approval channel in the background streaming
        # thread — deny file-write/apply_patch/shell tools so the agent can
        # review and query but can never mutate project source files.
        try:
            import codex_tool.tools as _ctools
            _ctools.PORTAL_MODE = True
        except Exception:
            pass
        from ipp_engine import IPPCodexEngine  # agentic_check flat imports
        _defense_engine["engine"] = IPPCodexEngine()
    return _defense_engine["engine"]


def defense_chat_factory(message: str) -> Callable[[], Generator]:
    """Return a factory that streams one defense-agent turn on the
    shared engine (validates config eagerly so the caller can 500 fast)."""
    engine = _ensure_defense_engine()
    return lambda: engine.chat_stream(message)


def offense_chat_factory(agent, message: str) -> Callable[[], Generator]:
    """Return a factory that streams one offense-agent turn on a shared
    OffenseAgent instance (preserves conversation memory)."""
    return lambda: agent.engine.chat_stream(message)
