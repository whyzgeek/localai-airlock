# Troubleshooting and FAQ

Start with:

```bash
airlock doctor                       # rules, permissions, CA, proxy, control API, LocalAI
systemctl --user status airlock
tail -f ~/.local/state/airlock/airlock.log   # ids, counts, rule names and decisions only
```

## Claude Code shows `API Error: 400 ... pii_blocked`

airlock blocked the request. One of:

- an auto rule with `action = "block"` matched;
- LocalAI returned `block` for an entity no ask rule claims;
- you (or a timeout with `on_timeout = "block"`) blocked a held item;
- processing failed and airlock failed closed: LocalAI unreachable with `localai.required = true`, invalid JSON, an oversized body (over 10 MiB). The log says which.

## `airlock run` says it is refusing to start

The proxy is not listening. `airlock run` tries `systemctl --user start airlock` first. Check `systemctl --user status airlock` and the log. A common cause is another program on port 8444 or 8446 (the log says "could not start"); change `proxy.port` / `control.port`.

## The service won't start: "ask rules file ... is readable by other users"

Run the `chmod 600` the message names. airlock refuses rules files that others can read, as `ssh` does with keys.

## The browser page says "Open this page with the link..."

The page needs your access token. Run `airlock page` and open the link it prints. The token travels in the part of the link after `#`, which browsers never send over the network.

## `LocalAI request failed` although LocalAI works from my shell

The service does not see your shell's environment. Put `LOCALAI_API_KEY=...` (and any `AIRLOCK_*` overrides) in `~/.config/airlock/env`, one `KEY=value` per line, then `systemctl --user restart airlock`. `airlock check` and `airlock doctor` run in your shell, so they can succeed while the service fails.

## The pane says "airlock unavailable"

The service stopped. Requests fail until it is back; they never go out unchecked. `systemctl --user restart airlock`.

## I closed the pane

`/airlock` reopens it, or use **Review** on the line above the prompt. For the browser page, run `airlock page` and open the link it prints.

## My earlier decisions are gone

Decisions last for one Claude session. `/clear`, a new `claude` process, or restarting the airlock service starts over. For lasting behaviour, edit the rule files.

## The pane shows nothing, but `airlock status` shows held items

The pane shows the current session only. The browser page and `airlock status` show all sessions. The mod is silent in sessions not started with `airlock run`.

## A held value's source says only "tool result"

The tool call that produced it was not seen by airlock (for example it predates a service restart). The value and context are still shown.

## Everything is slow on big files

LocalAI analysis costs roughly 0.35 s per KB on typical hardware the first time airlock sees a text (results are cached). `airlock check FILE` shows the timing for your setup. Narrow `localai.detectors`, use a faster detector, or rely on regex auto rules for pattern-like data.

## Claude's replies appear all at once instead of streaming

mitmproxy buffers each response until it is complete before passing it on, so streamed replies arrive in one piece. Requests are unaffected. This is a known limitation.

## How do I see what airlock would do with some text?

`airlock check FILE`, `airlock check -` (stdin) or `airlock check --text "..."`. Nothing is sent to Claude.

## Does airlock send my data anywhere?

Request text goes to your LocalAI (`localai.url`) for detection. If that is another machine, use TLS and an API key. Nothing else leaves the machine through airlock; the views that show values listen on loopback only.

## Known limitations

- Linux with systemd only.
- Decisions and held requests live in memory: restarting the service forgets decisions and blocks requests held at that moment.
- If the control port is taken, airlock stops (nothing could be decided) and systemd retries every 2 seconds; `airlock run` refuses to start Claude meanwhile. Change `control.port`.
- Requests without any session information share one `unknown` session.
- Responses are buffered, not streamed (see above).
- The mod's tests need the Claude CLI and do not run in CI.
