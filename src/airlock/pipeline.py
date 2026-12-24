"""Analyze a request (auto rules, LocalAI, ask hits), then apply decisions to it.

Edits are byte-preserving: only changed JSON strings are rewritten, so
everything else, including signed thinking blocks, is forwarded unchanged.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Mapping

from airlock.detect import Detection
from airlock.json_spans import UnsafeRequest, reject_duplicate_keys, string_spans, target_string_paths
from airlock.rules import Rules
from airlock.scan import Hit, scan

MAX_BODY_BYTES = 10 * 1024 * 1024
_SKIPPED_BLOCKS = {"thinking", "redacted_thinking", "image", "document"}
_STRUCTURAL_KEYS = {"type", "id", "tool_use_id", "media_type", "name", "signature"}
# Claude Code's signed billing line in the system prompt: the API rejects it if changed.
_PROTECTED_PREFIXES = ("x-anthropic-billing-header:",)


@dataclass
class Analysis:
    body: bytes
    root: dict
    items: list[tuple[int, int, str, tuple]]  # (byte start, byte end, decoded value, path)
    blocked: bool
    hits: list[Hit] = field(default_factory=list)
    detections: dict[tuple, list[Detection]] = field(default_factory=dict)


def _eligible(root: dict, path: tuple) -> bool:
    """Content strings only: not structural fields, cache_control, or thinking/binary blocks."""
    if "cache_control" in path:
        return False
    if path[0] == "messages" and len(path) > 3:
        block = root["messages"][path[1]]["content"][path[3]]
        if isinstance(block, dict) and block.get("type") in _SKIPPED_BLOCKS:
            return False
        if isinstance(block, dict) and block.get("type") == "tool_use" and len(path) > 5 and path[4] == "input":
            return True  # tool input is user data, whatever its keys are called
    return not (isinstance(path[-1], str) and path[-1] in _STRUCTURAL_KEYS)


def ignored_reason(d: Detection, rules: Rules, entities: tuple[str, ...], min_score: float) -> str | None:
    """Why airlock ignores a LocalAI detection under the configured filters, or None if it counts."""
    claimed = {rule.entity.upper() for rule in rules.ask if rule.entity}
    if d.score < min_score:
        return f"score below {min_score:g}"
    if entities and d.entity_type.upper() not in ({e.upper() for e in entities} | claimed):
        return "not in entities"
    return None


def _protected(path: tuple, value: str) -> bool:
    return path[0] == "system" and value.lstrip().lower().startswith(_PROTECTED_PREFIXES)


def analyze(
    rules: Rules,
    body: bytes,
    client: Any,
    salt: bytes,
    required: bool = True,
    entities: tuple[str, ...] = (),
    min_score: float = 0.0,
    tools: Mapping[str, tuple[str, str]] | None = None,
) -> Analysis:
    if not body or len(body) > MAX_BODY_BYTES:
        raise UnsafeRequest("empty or oversized request body")
    try:
        root = json.loads(body.decode("utf-8"), object_pairs_hook=reject_duplicate_keys)
        paths = target_string_paths(root)
        spans = string_spans(body)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise UnsafeRequest("invalid JSON request") from exc

    items: list[tuple[int, int, str, tuple]] = []
    for path in paths:
        span = spans.get(path)
        if span is None:
            raise UnsafeRequest("JSON span mismatch")
        start, end, raw = span
        try:
            value = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise UnsafeRequest("invalid JSON string") from exc
        if _eligible(root, path) and not _protected(path, value):
            items.append((start, end, value, path))
    items.sort(key=lambda item: item[0])

    if any(rule.action == "block" and rule.regex.search(v) for _, _, v, _ in items for rule in rules.auto):
        return Analysis(body, root, items, blocked=True)

    detections: dict[tuple, list[Detection]] = {}
    if client is not None and items:
        try:
            results = client.analyze_many([v for _, _, v, _ in items])
        except UnsafeRequest:
            if required:
                raise
            results = [[] for _ in items]
        if len(results) != len(items):
            raise UnsafeRequest("invalid LocalAI result")
        kept = [[d for d in r if ignored_reason(d, rules, entities, min_score) is None] for r in results]
        detections = {path: r for (_, _, _, path), r in zip(items, kept) if r}

    claimed = {rule.entity.upper() for rule in rules.ask if rule.entity}
    if any(d.action == "block" and d.entity_type.upper() not in claimed
           for dets in detections.values() for d in dets):
        return Analysis(body, root, items, blocked=True, detections=detections)

    hits = scan(root, [(path, v) for _, _, v, path in items], rules, detections, salt, tools)
    return Analysis(body, root, items, blocked=False, hits=hits, detections=detections)


def apply(rules: Rules, analysis: Analysis, decisions: Mapping[str, str]) -> tuple[bytes, str]:
    body = analysis.body
    if analysis.blocked or any(decisions.get(h.key) == "block" for h in analysis.hits):
        return body, "blocked"
    claimed = {rule.entity.upper() for rule in rules.ask if rule.entity}
    replacements: list[tuple[int, int, bytes]] = []
    for start, end, value, path in analysis.items:
        # (start, end, token, priority): ask > pattern > LocalAI when spans overlap.
        spans: list[tuple[int, int, str, int]] = []
        for hit in analysis.hits:
            if hit.path == path and decisions.get(hit.key) == "mask":
                spans.append((hit.start, hit.end, f"[REDACTED:ask:{hit.rule}]", 0))
        for rule in rules.auto:
            if rule.action == "mask":
                spans.extend((m.start(), m.end(), f"[REDACTED:pattern:{rule.name}]", 1)
                             for m in rule.regex.finditer(value) if m.end() > m.start())
        for d in analysis.detections.get(path, []):
            if d.action == "mask" and d.entity_type.upper() not in claimed:
                spans.append((d.start, d.end, f"[REDACTED:{d.source}:{d.entity_type.upper()}]", 2))
        if not spans:
            continue
        final = _replace(value, spans)
        if final != value:
            replacements.append((start, end, json.dumps(final, ensure_ascii=False).encode("utf-8")))
    for start, end, encoded in sorted(replacements, reverse=True):
        body = body[:start] + encoded + body[end:]
    return body, "masked" if replacements else "unchanged"


def _replace(text: str, spans: list[tuple[int, int, str, int]]) -> str:
    """Merge overlapping spans (union, highest-priority token) and replace them."""
    merged: list[list[Any]] = []
    for start, end, token, priority in sorted(spans, key=lambda s: (s[0], s[3])):
        if merged and start < merged[-1][1]:
            last = merged[-1]
            last[1] = max(last[1], end)
            if priority < last[3]:
                last[2], last[3] = token, priority
        else:
            merged.append([start, end, token, priority])
    for start, end, token, _ in reversed(merged):
        text = text[:start] + token + text[end:]
    return text


def session_identity(headers: Mapping[str, str], root: dict) -> tuple[str, str]:
    """(session, agent): native Claude Code header, airlock tag, metadata, else unknown."""
    lowered = {k.lower(): v for k, v in headers.items()}
    agent = lowered.get("x-claude-code-request-class") or "unknown"
    for name in ("x-claude-code-session-id", "x-airlock-session"):
        if lowered.get(name):
            return lowered[name], agent
    user_id = (root.get("metadata") or {}).get("user_id") if isinstance(root, dict) else None
    if isinstance(user_id, str) and user_id.startswith("{"):
        try:
            session = json.loads(user_id).get("session_id")
        except (json.JSONDecodeError, AttributeError):
            session = None
        if isinstance(session, str) and session:
            return session, agent
    return "unknown", agent
