# Design

airlock sits between an AI client (Claude Code) and its API, finds values you flagged in each request, and holds the request until you decide what to do with them. This page explains how it works and why it is built this way.

## Goals

- **One decision per value per session.** A Claude Code session sends many requests: the main agent, subagents, background calls, retries. You decide about a value once and every request of that session follows that decision.
- **Clear context.** You see the full value, which rule matched, where it came from (your prompt, a tool result such as `Read · notes.txt`, Claude's own text, the system prompt) and the text around it.
- **Fail closed.** If anything goes wrong (LocalAI down, invalid JSON, an internal error) the request is blocked, never sent unchecked.
- **Change only what must change.** Everything airlock does not mask is forwarded byte-for-byte, including the signed thinking blocks the API verifies.
- **Values stay local.** Logs carry ids, counts, rule names and decisions, never bodies or values. The views that show values listen on loopback only.

## Components

```
                      ┌──────────────────────── airlock service (systemd --user) ───────────────────────┐
Claude Code ─HTTPS_PROXY─▶ proxy 127.0.0.1:8444 ──▶ analyze ──▶ ledger: hold / decide ──▶ apply ──▶ api.anthropic.com
     ▲                │          (mitmproxy)          │                  ▲                                      │
     │                │                               ▼                  │                                      │
     │                │                  LocalAI /api/pii/analyze   control API 127.0.0.1:8446                  │
     │                └──────────────────────────────────────────────────┼──────────────────────────────────────┘
     │                                                        ┌──────────┼──────────┐
     └──────── Claude Code mod (pane, band, status) ──────────┘     browser page   `airlock` CLI
```

| Piece | Module | Role |
| --- | --- | --- |
| Proxy | `addon.py`, `cli.py` (`build_master`) | mitmproxy, run in-process with the airlock addon attached directly (no watched script). Intercepts `POST /v1/messages*` to the configured hosts, runs analysis off the event loop, waits on the ledger, applies the decision. |
| Analysis | `pipeline.py`, `json_spans.py`, `scan.py` | Parses the body, finds every eligible string with its exact byte span, runs auto rules, LocalAI and ask rules, and records each hit with its source. |
| Detection | `detect.py` | LocalAI client: chunks long text (8 KiB, 1 KiB overlap), converts byte offsets to characters, caches results, fails closed. |
| Ledger | `ledger.py` | Per-session memory of findings and decisions; holds requests until every finding they contain is decided or times out. |
| Control API | `control.py` | Loopback HTTP API and the browser page; every data call needs the owner-only access token. |
| Tool index | `responses.py` | Remembers tool calls seen in responses, so a later tool result can say which tool produced it. |
| CLI | `cli.py` | `init`, `serve`, `run`, `status`, `decide`, `check`, `doctor`. |
| Claude Code mod | `claude-code/airlock/` | Pane, band above the prompt, status entry and `/airlock`, all fed by the control API. |

## A request, step by step

1. **Launch.** `airlock run -- claude` starts Claude Code with `HTTPS_PROXY` pointing at airlock and `NODE_EXTRA_CA_CERTS` trusting airlock's private CA for that process only. It refuses to start Claude if the proxy is not running.
2. **Intercept.** mitmproxy decrypts traffic for the hosts in `proxy.hosts` only; anything else passes through as an opaque tunnel. Only `POST /v1/messages` and `/v1/messages/*` bodies are inspected. Request headers starting with `x-airlock-` are removed before forwarding.
3. **Analyze** (in a worker thread, so a slow LocalAI never stalls other traffic):
   - The body is parsed with duplicate keys rejected; bodies over 10 MiB are refused.
   - Every JSON string gets its exact byte span in the original body.
   - Eligible strings are content: message text, tool inputs and results, the system prompt. Structural fields (`type`, `id`, `name`, `signature`, ...), `cache_control`, thinking, image and document blocks are skipped, and so is Claude Code's signed billing line, which the API rejects if changed.
   - Auto rules (regex) run first; an auto `block` stops here without calling LocalAI.
   - LocalAI analyzes the strings; its detections are filtered by `localai.entities` and `localai.min_score`. A LocalAI `block` on an entity no ask rule claims blocks the request.
   - Ask rules (substring or LocalAI entity) produce hits. Each hit records its rule, value, source and surrounding text.
4. **Hold.** The ledger groups hits by session and by finding (rule + normalised value). If any finding in this request is undecided, the request waits. Every request of the session containing that value waits on the same finding.
5. **Decide.** You choose **Send as-is**, **Mask** or **Block** in the pane, the browser page or the CLI, per item or for all. If nobody decides within `ask.timeout` seconds, the rule's own `on_timeout` action applies.
6. **Apply.** Any `block` returns HTTP 400 with `{"type":"error","error":{"type":"pii_blocked",...}}`. Otherwise each masked span is replaced by `[REDACTED:ask:<rule>]`, `[REDACTED:pattern:<rule>]` or `[REDACTED:<source>:<ENTITY>]` (LocalAI's convention). Overlaps are merged with priority ask > pattern > LocalAI, and edits are spliced from the end so other offsets stay valid. Bytes outside masked spans are unchanged.
7. **Response.** Tool calls in the response are recorded in the tool index; the flow is then dropped from mitmproxy's memory.

## Sessions and identity

The session comes from Claude Code's own `x-claude-code-session-id` header, then the mod's `x-airlock-session` tag, then `metadata.user_id`'s `session_id`; failing all three it is `unknown`. The agent label (`main`, `subagent`, `auxiliary`, ...) comes from `x-claude-code-request-class`. `/clear` or a new `claude` process starts a new session, and with it a fresh set of decisions.

Decisions are deliberately session-scoped: a new session asks again. To change behaviour for all sessions, edit the rule file.

## Server-side threads

Recent Claude Code versions keep the conversation on the server: each request carries only the new messages (the body has a `thread` key). Two consequences:

- A value is usually seen once, in the request that first carries it, so far fewer repeats need matching.
- A tool result arrives without the tool call it answers, because that call came in the previous response. airlock records tool calls from responses (id, name, a short input summary, in memory, bounded) so the pane can still say `tool result · Read · {"file_path": ...}`.

## The ledger

- A finding's key is a salted hash of rule name and normalised value (casefolded for case-insensitive and entity rules). The salt is random per process, so keys mean nothing outside it.
- `observe` records a request's hits and returns the undecided ones; `wait` blocks until each is decided or times out (event plus at most 1 s polling).
- Decisions can be changed while a session lasts; a changed decision applies to requests from then on.
- Sessions idle for 12 hours are forgotten. Everything is in memory: restarting the service forgets all decisions, and requests held at that moment are blocked.

## Detection with LocalAI

airlock calls `POST <url>/api/pii/analyze` with each text (and `detectors` when configured). Results are cached by content hash (4096 entries), so text seen before costs nothing. Long text is sent in 8 KiB chunks with 1 KiB overlap. LocalAI is slow on large text (about 0.35 s per KB on a typical CPU/GPU setup), so the first sight of a big file can add seconds; `airlock check` shows the timing for your setup.

## Security model

See [SECURITY.md](../SECURITY.md): what is inspected and what is not, loopback surfaces, the private CA, and the owner-only rules file.

## Why not ...

- **LocalAI's own MITM proxy?** It masks or blocks automatically but has no approval step. airlock keeps LocalAI's detectors and conventions and adds the human decision.
- **A Claude Code hook only?** Hooks see prompts and tool calls, not the final API request, and cannot hold every request a session makes (subagents, background calls, retries) in one place.
- **Remember decisions across sessions?** A decision is about a value in a context. Persisting it would silently widen it; the rule file is the explicit, reviewable place for lasting behaviour.
