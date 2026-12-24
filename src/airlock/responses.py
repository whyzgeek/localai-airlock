"""Tool calls seen in API responses.

With server-side threads a request carries only new messages, so a tool_result
arrives without the tool_use it answers. airlock records each tool_use (id,
name, input summary) from responses so the pane can still say where a value
came from. Kept in memory only, bounded.
"""
from __future__ import annotations

import json
import threading
from collections import OrderedDict
from typing import Any, Mapping

from airlock.scan import TOOL_INPUT_CHARS

ToolInfo = tuple[str, str]  # (name, input summary)


def _summary(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))[:TOOL_INPUT_CHARS]


def _from_stream(text: str) -> dict[str, ToolInfo]:
    open_blocks: dict[int, dict] = {}
    found: dict[str, ToolInfo] = {}
    for line in text.splitlines():
        if not line.startswith("data:"):
            continue
        try:
            event = json.loads(line[5:].strip())
        except json.JSONDecodeError:
            continue
        if not isinstance(event, dict):
            continue
        kind, index = event.get("type"), event.get("index")
        if kind == "content_block_start":
            block = event.get("content_block") or {}
            if block.get("type") == "tool_use" and isinstance(block.get("id"), str):
                open_blocks[index] = {"id": block["id"], "name": str(block.get("name") or ""),
                                      "input": block.get("input") or {}, "parts": []}
        elif kind == "content_block_delta" and index in open_blocks:
            delta = event.get("delta") or {}
            if delta.get("type") == "input_json_delta":
                open_blocks[index]["parts"].append(str(delta.get("partial_json") or ""))
        elif kind == "content_block_stop" and index in open_blocks:
            block = open_blocks.pop(index)
            raw = "".join(block["parts"])
            try:
                tool_input = json.loads(raw) if raw else block["input"]
            except json.JSONDecodeError:
                tool_input = raw
            found[block["id"]] = (block["name"], _summary(tool_input))
    return found


def _from_json(text: str) -> dict[str, ToolInfo]:
    try:
        root = json.loads(text)
    except json.JSONDecodeError:
        return {}
    content = root.get("content") if isinstance(root, dict) else None
    found: dict[str, ToolInfo] = {}
    for block in content if isinstance(content, list) else []:
        if isinstance(block, dict) and block.get("type") == "tool_use" and isinstance(block.get("id"), str):
            found[block["id"]] = (str(block.get("name") or ""), _summary(block.get("input")))
    return found


def tool_uses(body: bytes, content_type: str) -> dict[str, ToolInfo]:
    """tool_use id -> (name, input summary) from a streamed or plain JSON Messages response."""
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return {}
    if "text/event-stream" in content_type.lower():
        return _from_stream(text)
    return _from_json(text)


class ToolIndex:
    """Bounded, thread-safe map of tool_use id -> (name, input summary)."""

    def __init__(self, limit: int = 4096) -> None:
        self.limit = limit
        self._items: OrderedDict[str, ToolInfo] = OrderedDict()
        self._lock = threading.Lock()

    def add(self, items: Mapping[str, ToolInfo]) -> None:
        with self._lock:
            for key, value in items.items():
                self._items[key] = value
                self._items.move_to_end(key)
            while len(self._items) > self.limit:
                self._items.popitem(last=False)

    def snapshot(self) -> dict[str, ToolInfo]:
        with self._lock:
            return dict(self._items)
