"""Per-session findings and decisions: the airlock's memory for one Claude session.

A finding is one flagged value within a session. Its decision covers every
request in that session (main agent and subagents) until the session goes idle.
Thread-safe: the control API decides from its own threads; requests wait in the
proxy's event loop.
"""
from __future__ import annotations

import asyncio
import threading
import time
from dataclasses import asdict, dataclass, field
from typing import Callable

from airlock.rules import DECISIONS
from airlock.scan import Hit, Source

MAX_SOURCES = 20
POLL_SECONDS = 1.0


@dataclass
class Finding:
    key: str
    rule: str
    value: str
    on_timeout: str
    first_seen: float
    deadline: float
    sources: list[Source] = field(default_factory=list)
    hits: int = 0
    agents: set[str] = field(default_factory=set)
    decision: str | None = None
    decided_by: str | None = None


@dataclass
class _Session:
    findings: dict[str, Finding] = field(default_factory=dict)
    held: int = 0
    last_seen: float = 0.0
    event: asyncio.Event | None = None


class Ledger:
    def __init__(
        self,
        timeout_seconds: float,
        clock: Callable[[], float] = time.monotonic,
        idle_ttl: float = 43200,
    ):
        self.timeout_seconds = timeout_seconds
        self.clock = clock
        self.idle_ttl = idle_ttl
        self._sessions: dict[str, _Session] = {}
        self._lock = threading.RLock()
        self._loop: asyncio.AbstractEventLoop | None = None

    # -- request side (event loop) -------------------------------------------

    def observe(self, session: str, agent: str, hits: list[Hit]) -> list[str]:
        """Record a request's hits; return the keys that still need a decision."""
        now = self.clock()
        with self._lock:
            self._expire(now)
            state = self._sessions.setdefault(session, _Session())
            state.last_seen = now
            counts: dict[str, int] = {}
            for hit in hits:
                finding = state.findings.get(hit.key)
                if finding is None:
                    finding = Finding(hit.key, hit.rule, hit.value, hit.on_timeout,
                                      now, now + self.timeout_seconds)
                    state.findings[hit.key] = finding
                counts[hit.key] = counts.get(hit.key, 0) + 1
                finding.agents.add(agent)
                if hit.source not in finding.sources:
                    finding.sources.append(hit.source)
                    del finding.sources[:-MAX_SOURCES]
            for key, count in counts.items():
                state.findings[key].hits = count
            self._apply_timeouts(state, now)
            pending: list[str] = []
            for key in counts:
                if state.findings[key].decision is None:
                    pending.append(key)
            return pending

    async def wait(self, session: str, keys: list[str]) -> dict[str, str]:
        """Wait until every key is decided by the user or by its timeout."""
        self._loop = asyncio.get_running_loop()
        with self._lock:
            state = self._sessions.setdefault(session, _Session())
            state.held += 1
        try:
            while True:
                with self._lock:
                    now = self.clock()
                    state.last_seen = now
                    self._apply_timeouts(state, now)
                    findings = [state.findings[k] for k in keys]
                    if all(f.decision is not None for f in findings):
                        return {f.key: f.decision for f in findings}
                    if state.event is None:
                        state.event = asyncio.Event()
                    event = state.event
                    remaining = min(f.deadline for f in findings if f.decision is None) - now
                try:
                    await asyncio.wait_for(event.wait(), timeout=max(0.0, min(remaining, POLL_SECONDS)))
                except asyncio.TimeoutError:
                    pass
        finally:
            with self._lock:
                state.held -= 1

    # -- control side (any thread) -------------------------------------------

    def decide(self, session: str, decisions: dict[str, str]) -> int:
        with self._lock:
            state = self._sessions.get(session)
            if state is None:
                return 0
            applied = 0
            for key, decision in decisions.items():
                finding = state.findings.get(key)
                if finding is None or decision not in DECISIONS:
                    continue
                finding.decision, finding.decided_by = decision, "user"
                applied += 1
            state.last_seen = self.clock()
        if applied:
            self._notify(session)
        return applied

    def decide_all(self, session: str, decision: str) -> int:
        with self._lock:
            state = self._sessions.get(session)
            if state is None or decision not in DECISIONS:
                return 0
            pending = {k: decision for k, f in state.findings.items() if f.decision is None}
        return self.decide(session, pending)

    def held(self, session: str) -> int:
        with self._lock:
            state = self._sessions.get(session)
            return 0 if state is None else state.held

    def snapshot(self, session: str | None = None) -> dict | None:
        now = self.clock()
        with self._lock:
            self._expire(now)
            for state in self._sessions.values():
                self._apply_timeouts(state, now)
            if session is not None:
                state = self._sessions.get(session)
                if state is None:
                    return None
                return {
                    "session": session,
                    "held": state.held,
                    "findings": [self._finding_json(f, now) for f in state.findings.values()],
                }
            return {"sessions": [self._summary(name, s, now) for name, s in self._sessions.items()]}

    # -- internals -----------------------------------------------------------

    def _notify(self, session: str) -> None:
        def wake() -> None:
            with self._lock:
                state = self._sessions.get(session)
                event = None if state is None else state.event
                if state is not None:
                    state.event = None
            if event is not None:
                event.set()

        loop = self._loop
        if loop is None or loop.is_closed():
            return
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is loop:
            wake()
        else:
            loop.call_soon_threadsafe(wake)

    def _apply_timeouts(self, state: _Session, now: float) -> None:
        for finding in state.findings.values():
            if finding.decision is None and now >= finding.deadline:
                finding.decision, finding.decided_by = finding.on_timeout, "timeout"

    def _expire(self, now: float) -> None:
        stale = [name for name, s in self._sessions.items()
                 if s.held == 0 and now - s.last_seen > self.idle_ttl]
        for name in stale:
            del self._sessions[name]

    @staticmethod
    def _finding_json(f: Finding, now: float) -> dict:
        return {
            "key": f.key,
            "rule": f.rule,
            "value": f.value,
            "on_timeout": f.on_timeout,
            "hits": f.hits,
            "agents": sorted(f.agents),
            "sources": [asdict(s) for s in f.sources],
            "decision": f.decision,
            "decided_by": f.decided_by,
            "seconds_left": max(0.0, f.deadline - now) if f.decision is None else 0.0,
        }

    @staticmethod
    def _summary(name: str, s: _Session, now: float) -> dict:
        pending = [f for f in s.findings.values() if f.decision is None]
        return {
            "session": name,
            "pending": len(pending),
            "decided": len(s.findings) - len(pending),
            "held": s.held,
            "agents": sorted({a for f in s.findings.values() for a in f.agents}),
            "next_deadline": min((f.deadline - now for f in pending), default=None),
        }
