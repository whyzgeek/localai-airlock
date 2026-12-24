"""Rules loading and raw-span request redaction."""
from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal




Decision = Literal["allow", "mask", "block"]
DECISIONS = ("allow", "mask", "block")


@dataclass(frozen=True)
class AutoRule:
    """Acts without asking: mask or block every match."""

    name: str
    regex: re.Pattern[str]
    action: str


@dataclass(frozen=True)
class AskRule:
    """Holds the request until the user decides; `on_timeout` applies if nobody does."""

    name: str
    on_timeout: str
    substring: str | None = None
    entity: str | None = None
    case_insensitive: bool = True

    def find_spans(self, text: str) -> list[tuple[int, int]]:
        if not self.substring:
            return []
        if not self.case_insensitive:
            return _find_spans(text, self.substring)
        folded_text, index_map = _casefold_with_map(text)
        folded_needle = self.substring.casefold()
        if not folded_needle:
            return []
        spans: list[tuple[int, int]] = []
        folded_start = 0
        while True:
            start = folded_text.find(folded_needle, folded_start)
            if start < 0:
                break
            end = start + len(folded_needle)
            original_start = index_map[start]
            original_end = index_map[end - 1] + 1
            if original_end > original_start:
                spans.append((original_start, original_end))
            folded_start = end
        return _merge_spans(spans)


def _find_spans(text: str, needle: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    start = 0
    while True:
        index = text.find(needle, start)
        if index < 0:
            break
        end = index + len(needle)
        spans.append((index, end))
        start = end
    return spans


def _casefold_with_map(text: str) -> tuple[str, list[int]]:
    folded_parts: list[str] = []
    index_map: list[int] = []
    for index, char in enumerate(text):
        folded = char.casefold()
        folded_parts.append(folded)
        index_map.extend([index] * len(folded))
    return "".join(folded_parts), index_map


def _merge_spans(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for start, end in sorted(spans):
        if end <= start:
            continue
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    return merged


class Rules:
    def __init__(self, auto: tuple[AutoRule, ...] | list[AutoRule] = (), ask: tuple[AskRule, ...] | list[AskRule] = ()):
        self.auto = tuple(auto)
        self.ask = tuple(ask)


_FLAGS = {"ignorecase": re.IGNORECASE, "dotall": re.DOTALL, "multiline": re.MULTILINE}


def _read_entries(path: Path) -> list[dict[str, Any]]:
    with path.open("rb") as handle:
        document = tomllib.load(handle)
    entries = document.get("rule", [])
    if not isinstance(entries, list) or any(not isinstance(e, dict) for e in entries):
        raise ValueError(f"{path.name}: rules must be [[rule]] tables")
    return entries


def _ask_rule(entry: dict[str, Any]) -> AskRule:
    allowed = {"name", "action", "substring", "entity", "case_insensitive", "on_timeout"}
    substring, entity = entry.get("substring"), entry.get("entity")
    case_insensitive = entry.get("case_insensitive", True)
    if (
        set(entry) - allowed
        or entry.get("action") != "ask"
        or entry.get("on_timeout") not in DECISIONS
        or (substring is None) == (entity is None)
        or (substring is not None and (not isinstance(substring, str) or not substring))
        or (entity is not None and (not isinstance(entity, str) or not entity))
        or not isinstance(case_insensitive, bool)
    ):
        raise ValueError(f"invalid ask rule: {entry.get('name')!r}")
    return AskRule(entry["name"], entry["on_timeout"], substring, entity, case_insensitive)


def _auto_rule(entry: dict[str, Any]) -> AutoRule:
    allowed = {"name", "pattern", "action", "flags"}
    pattern, flags = entry.get("pattern"), entry.get("flags", [])
    if (
        set(entry) - allowed
        or entry.get("action") not in {"mask", "block"}
        or not isinstance(pattern, str)
        or not isinstance(flags, list)
        or any(flag not in _FLAGS for flag in flags)
    ):
        raise ValueError(f"invalid auto rule: {entry.get('name')!r}")
    compiled = 0
    for flag in flags:
        compiled |= _FLAGS[flag]
    return AutoRule(entry["name"], re.compile(pattern, compiled), entry["action"])


def require_private(path: Path) -> None:
    """Refuse a file that holds secret values if group or other users can read or write it (as ssh does)."""
    if path.stat().st_mode & 0o077:
        raise ValueError(f"ask rules file {path} is readable by other users; run: chmod 600 {path}")


def load_rules(ask_path: Path | None, auto_path: Path | None, *, private: bool = False) -> Rules:
    """Load ask and auto rules from TOML files; a missing path gives no rules.

    With private=True the ask rules file, which holds the values you flagged, must be owner-only.
    """
    if private and ask_path:
        require_private(ask_path)
    names: set[str] = set()

    def checked(entry: dict[str, Any]) -> dict[str, Any]:
        name = entry.get("name")
        if not isinstance(name, str) or not name or name in names:
            raise ValueError("rule names must be non-empty and unique across files")
        names.add(name)
        return entry

    ask = [_ask_rule(checked(e)) for e in _read_entries(ask_path)] if ask_path else []
    auto = [_auto_rule(checked(e)) for e in _read_entries(auto_path)] if auto_path else []
    return Rules(auto, ask)
