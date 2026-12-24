"""JSON string-span editing without re-serializing untouched content."""
from __future__ import annotations

import json
import re
from typing import Any


class UnsafeRequest(ValueError):
    """The request cannot be processed without risking data loss or leakage."""


def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise UnsafeRequest("duplicate JSON key")
        result[key] = value
    return result


def collect_content_strings(value: Any, path: tuple[Any, ...], out: set[tuple[Any, ...]]) -> None:
    """Collect string values below a message content or system value."""
    if isinstance(value, str):
        out.add(path)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            collect_content_strings(item, path + (index,), out)
    elif isinstance(value, dict):
        for key, item in value.items():
            collect_content_strings(item, path + (key,), out)


def target_string_paths(root: Any) -> set[tuple[Any, ...]]:
    """Return only message-content/system text paths; tools are never scanned."""
    if not isinstance(root, dict) or not isinstance(root.get("messages"), list):
        raise UnsafeRequest("expected an Anthropic messages object")
    paths: set[tuple[Any, ...]] = set()
    for index, message in enumerate(root["messages"]):
        if not isinstance(message, dict):
            raise UnsafeRequest("invalid message")
        if "content" in message:
            collect_content_strings(message["content"], ("messages", index, "content"), paths)
    if "system" in root:
        collect_content_strings(root["system"], ("system",), paths)
    return paths


_NUMBER = re.compile(rb"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")


class SpanParser:
    """A small JSON lexer that records value-string byte offsets."""

    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0
        self.spans: dict[tuple[Any, ...], tuple[int, int, bytes]] = {}

    def parse(self) -> dict[tuple[Any, ...], tuple[int, int, bytes]]:
        self._value(())
        self._whitespace()
        if self.pos != len(self.data):
            raise UnsafeRequest("trailing JSON data")
        return self.spans

    def _whitespace(self) -> None:
        while self.pos < len(self.data) and self.data[self.pos] in b" \t\r\n":
            self.pos += 1

    def _value(self, path: tuple[Any, ...]) -> None:
        self._whitespace()
        if self.pos >= len(self.data):
            raise UnsafeRequest("missing JSON value")
        char = self.data[self.pos]
        if char == 0x22:
            self._string(path, record=True)
        elif char == 0x7B:
            self._object(path)
        elif char == 0x5B:
            self._array(path)
        else:
            self._scalar()

    def _string(self, path: tuple[Any, ...], record: bool) -> str:
        start = self.pos
        self.pos += 1
        while self.pos < len(self.data):
            char = self.data[self.pos]
            if char == 0x22:
                self.pos += 1
                raw = self.data[start:self.pos]
                value = json.loads(raw.decode("utf-8"))
                if record:
                    self.spans[path] = (start, self.pos, raw)
                return value
            if char == 0x5C:
                self.pos += 2
            else:
                if char < 0x20:
                    raise UnsafeRequest("control character in JSON string")
                self.pos += 1
        raise UnsafeRequest("unterminated JSON string")

    def _object(self, path: tuple[Any, ...]) -> None:
        self.pos += 1
        self._whitespace()
        if self.pos < len(self.data) and self.data[self.pos] == 0x7D:
            self.pos += 1
            return
        while True:
            self._whitespace()
            if self.pos >= len(self.data) or self.data[self.pos] != 0x22:
                raise UnsafeRequest("expected JSON object key")
            key = self._string((), record=False)
            self._whitespace()
            if self.pos >= len(self.data) or self.data[self.pos] != 0x3A:
                raise UnsafeRequest("expected JSON colon")
            self.pos += 1
            self._value(path + (key,))
            self._whitespace()
            if self.pos >= len(self.data):
                raise UnsafeRequest("unterminated JSON object")
            char = self.data[self.pos]
            self.pos += 1
            if char == 0x7D:
                return
            if char != 0x2C:
                raise UnsafeRequest("expected JSON object separator")

    def _array(self, path: tuple[Any, ...]) -> None:
        self.pos += 1
        self._whitespace()
        if self.pos < len(self.data) and self.data[self.pos] == 0x5D:
            self.pos += 1
            return
        index = 0
        while True:
            self._value(path + (index,))
            index += 1
            self._whitespace()
            if self.pos >= len(self.data):
                raise UnsafeRequest("unterminated JSON array")
            char = self.data[self.pos]
            self.pos += 1
            if char == 0x5D:
                return
            if char != 0x2C:
                raise UnsafeRequest("expected JSON array separator")

    def _scalar(self) -> None:
        for literal in (b"true", b"false", b"null"):
            if self.data.startswith(literal, self.pos):
                self.pos += len(literal)
                return
        match = _NUMBER.match(self.data, self.pos)
        if not match:
            raise UnsafeRequest("invalid JSON scalar")
        self.pos = match.end()


def string_spans(data: bytes) -> dict[tuple[Any, ...], tuple[int, int, bytes]]:
    return SpanParser(data).parse()
