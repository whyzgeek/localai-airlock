# Changelog

## Unreleased

- `airlock add`: add values to ask about from a hidden prompt or stdin (`secret1, secret2, ...`); one rule each, with neutral names.

## 0.1.0 (2026-12-23)

First release.


- Per-session ledger: one decision per flagged value covers every request of a Claude session, including subagents, background calls and retries.
- Ask rules by substring or LocalAI entity type, each with an `on_timeout` action.
- LocalAI `/api/pii/analyze` client with caching and fail-closed handling; LocalAI mask/block actions honoured.
- Byte-preserving request edits; thinking, image and document blocks untouched.
- Loopback control API, browser page, and `airlock` CLI (`init`, `serve`, `run`, `status`, `decide`, `check`, `doctor`).
- `localai.entities` and `localai.min_score` filters; Claude Code's signed billing line is never edited.
- Ask rules (your secret values) live in `~/.local/share/airlock/private/` and are refused unless owner-only.
- `airlock check`: dry run of rules and LocalAI detections on a file or text.
- Control API access token (owner-only file), `airlock page` for the browser link; "For all" decides only the items shown.
- mitmproxy runs in-process with the addon attached directly (no watched script); the service reads `~/.config/airlock/env`.
- Claude Code mod: pane with pending items first and decided ones collapsed, keyboard shortcuts, above-prompt band, status entry and `/airlock`.
- Generic auto rules (keys, tokens, private keys, URL credentials, private addresses), all masking, installed by `airlock init`.
- Tool results name their tool even when Claude Code sends only new messages (server-side threads).
