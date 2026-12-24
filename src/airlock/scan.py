"""Find every ask-rule hit in a request, with where it came from."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Mapping

from airlock.detect import Detection
from airlock.rules import AskRule, Rules

CONTEXT_CHARS = 80
TOOL_INPUT_CHARS = 200
_SKIPPED_BLOCKS = {"thinking", "redacted_thinking", "image", "document"}


@dataclass(frozen=True)
class Source:
    kind: str  # "user" | "assistant" | "tool_result" | "tool_input" | "system"
    tool: str | None
    tool_input: str | None
    message_index: int | None
    before: str
    after: str


@dataclass(frozen=True)
class Hit:
    key: str
    rule: str
    value: str
    on_timeout: str
    source: Source
    path: tuple
    start: int
    end: int


def finding_key(salt: bytes, rule: AskRule, value: str) -> str:
    folded = rule.entity is not None or rule.case_insensitive
    norm = value.casefold() if folded else value
    digest = hashlib.sha256(salt + rule.name.encode() + b"\0" + norm.encode())
    return digest.hexdigest()[:16]


def _summary(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))[:TOOL_INPUT_CHARS]


def _find_tool_use(messages: list, before_index: int, tool_use_id: Any) -> dict | None:
    for index in range(before_index - 1, -1, -1):
        content = messages[index].get("content") if isinstance(messages[index], dict) else None
        if isinstance(content, list):
            for block in content:
                if isinstance(block, dict) and block.get("type") == "tool_use" and block.get("id") == tool_use_id:
                    return block
    return None


def _origin(root: dict, path: tuple, tools: Mapping[str, tuple[str, str]] | None = None
            ) -> tuple[str, str | None, str | None, int | None] | None:
    """(kind, tool, tool_input, message_index), or None when the path must not be scanned."""
    if path[0] == "system":
        return "system", None, None, None
    index = path[1]
    message = root["messages"][index]
    role_kind = "assistant" if message.get("role") == "assistant" else "user"
    if len(path) <= 3:
        return role_kind, None, None, index
    block = message["content"][path[3]]
    kind = block.get("type") if isinstance(block, dict) else None
    if kind in _SKIPPED_BLOCKS:
        return None
    if kind == "tool_result":
        tool_use = _find_tool_use(root["messages"], index, block.get("tool_use_id"))
        if tool_use is None:
            known = (tools or {}).get(block.get("tool_use_id"))
            if known:
                return "tool_result", known[0], known[1], index
            return "tool_result", None, None, index
        return "tool_result", tool_use.get("name"), _summary(tool_use.get("input")), index
    if kind == "tool_use":
        return "tool_input", block.get("name"), _summary(block.get("input")), index
    return role_kind, None, None, index


def scan(
    root: dict,
    values: list[tuple[tuple, str]],
    rules: Rules,
    detections: dict[tuple, list[Detection]],
    salt: bytes,
    tools: Mapping[str, tuple[str, str]] | None = None,
) -> list[Hit]:
    hits: list[Hit] = []
    for path, text in values:
        origin = _origin(root, path, tools)
        if origin is None:
            continue
        spans: list[tuple[AskRule, int, int]] = []
        for rule in rules.ask:
            if rule.substring:
                spans.extend((rule, start, end) for start, end in rule.find_spans(text))
            elif rule.entity:
                wanted = rule.entity.upper()
                spans.extend(
                    (rule, d.start, d.end)
                    for d in detections.get(path, [])
                    if d.entity_type.upper() == wanted and 0 <= d.start < d.end <= len(text)
                )
        kind, tool, tool_input, message_index = origin
        for rule, start, end in sorted(spans, key=lambda item: item[1]):
            value = text[start:end]
            source = Source(
                kind, tool, tool_input, message_index,
                text[max(0, start - CONTEXT_CHARS):start], text[end:end + CONTEXT_CHARS],
            )
            hits.append(Hit(finding_key(salt, rule, value), rule.name, value, rule.on_timeout,
                            source, path, start, end))
    return hits
