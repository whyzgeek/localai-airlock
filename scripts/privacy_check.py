#!/usr/bin/env python3
"""Fail if files contain shapes of personal data: real-looking home paths or emails.

Generic by design: it holds no real value, only shapes and placeholder allow-lists.
A line containing the marker "privacy-check: allow" is skipped (fixtures).
Usage: privacy_check.py [ROOT]   (exit 1 and print file:line for each finding)
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

SKIP_DIRS = {".git", ".pytest_cache", ".venv", "venv", "__pycache__", ".superpowers", "dist", "build", "node_modules"}
SKIP_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".whl", ".gz", ".zip", ".pyc"}
PLACEHOLDER_USERS = {"alice", "bob", "carol", "user", "runner", "<name>", "<user>", "you", "me"}
PLACEHOLDER_EMAIL_DOMAINS = (
    "example.com", "example.org", "example.net", "example.internal",
    "users.noreply.github.com", "anthropic.com",
)
HOME = re.compile(r"(?:/home/|/Users/|/media/)([^/\s\"'`)]+)")  # privacy-check: allow
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")


def findings(root: Path) -> list[str]:
    out: list[str] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.suffix in SKIP_SUFFIXES:
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        rel = path.relative_to(root)
        for number, line in enumerate(text.splitlines(), 1):
            if "privacy-check: allow" in line:
                continue
            for match in HOME.finditer(line):
                if match.group(1) not in PLACEHOLDER_USERS:
                    out.append(f"{rel}:{number}: home-like path")
            for match in EMAIL.finditer(line):
                domain = match.group(1).lower()
                if not any(domain == d or domain.endswith("." + d) for d in PLACEHOLDER_EMAIL_DOMAINS):
                    out.append(f"{rel}:{number}: email address")
    return out


def main(argv: list[str]) -> int:
    root = Path(argv[1] if len(argv) > 1 else ".").resolve()
    found = findings(root)
    for line in found:
        print(line)
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
