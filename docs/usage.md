# Usage

## Requirements

- Linux with systemd (the service runs as a systemd user unit). macOS and Windows are not supported yet.
- Python 3.12 or newer (required by mitmproxy 12), and [pipx](https://pipx.pypa.io/) (or a virtualenv).
- [LocalAI](https://localai.io) with its PII middleware (`POST /api/pii/analyze`) and at least one PII detector configured. See LocalAI's *Middleware: PII filtering* documentation.
- Claude Code, with plugin mods for the pane (optional: the browser page and CLI work without it).

Tested with LocalAI v5.3.0, Claude Code 2.1.354, mitmproxy 12.3.2 and Python 3.12.

## Install

```bash
pipx install git+https://github.com/whyzgeek/localai-airlock
airlock init --systemd
```

`airlock init` creates, without overwriting anything that exists:

| Path | What |
| --- | --- |
| `~/.config/airlock/config.toml` | settings (no secrets) |
| `~/.local/share/airlock/private/ask-rules.toml` | your ask rules: the values you flag. Folder 0700, file 0600 |
| `~/.config/airlock/auto-rules.toml` | generic secret and private-address patterns (mask) |
| `~/.local/share/airlock/ca/` | airlock's private CA (key 0600) |
| `~/.local/state/airlock/airlock.log` | log (no bodies or values) |
| `~/.config/systemd/user/airlock.service` | with `--systemd`: the user service, enabled and started |

Point airlock at your LocalAI in `~/.config/airlock/config.toml`:

```toml
[localai]
url = "http://127.0.0.1:8080"
detectors = ["my-pii-detector"]     # empty: LocalAI's default detector
entities = ["email", "phone_number"] # start narrow; see docs/rules.md
min_score = 0.95
```

`airlock init` also writes `~/.config/airlock/auto-rules.toml`: generic patterns for API keys, tokens, private keys, credentials in URLs and private network addresses. They all mask. Edit or delete the file to change that (see [rules.md](rules.md)).

Then:

```bash
systemctl --user restart airlock
airlock doctor        # every line should start with "ok"
```

### The Claude Code mod

Inside Claude Code:

```
/plugin install airlock --marketplace whyzgeek/localai-airlock
```

If that form is not available in your Claude Code version, add the marketplace first: `/plugin marketplace add whyzgeek/localai-airlock`, then `/plugin install airlock@localai-airlock`. From a shell: `claude plugin marketplace add whyzgeek/localai-airlock && claude plugin install airlock@localai-airlock`.

### Start Claude Code through airlock

```bash
airlock run -- claude
alias claude='airlock run -- claude'    # make it the default
```

`airlock run` starts the service if needed and refuses to start Claude without it. If airlock stops during a session, requests fail instead of going out directly. Sessions started without `airlock run` don't go through airlock, and the mod stays silent in them.

## Deciding

When a request contains a value matched by an ask rule, it waits.

### In Claude Code

- A line above the prompt says how many items are held, with a **Review** button.
- The airlock pane opens by itself (without taking the keyboard from the prompt).
- `/airlock` reopens the pane at any time.

The pane:

```
Needs your decision · 2 items
For all 2 items:  [a Send as-is] [m Mask] [b Block]
────────────────────────
1. project_codename  Example Codename
from: tool result · Read · {"file_path":"notes.txt"}
…release notes for [Example Codename] go out on…
If you don't decide: mask in 280 s · agent: subagent
[Send as-is] [Mask] [Block]
────────────────────────
2. …
────────────────────────
Decided this session (1)  [d Show]
```

- With one item there is no "For all" row; that item's buttons take the shortcuts.
- **Keys:** `/airlock` and **Review** open the pane with the keyboard in it. **Tab**/arrows move between buttons, **Enter** presses, **Esc** returns to the prompt. **Ctrl+X Tab** moves the keyboard into an open pane. Shortcuts: `a` send all as-is, `m` mask all, `b` block all, `d` show or hide decided items.
- Decided items collapse at the bottom; each can still be changed for the rest of the session.

### In a browser

```bash
airlock page      # prints http://127.0.0.1:8446/#token=...
```

Open the printed link. The page shows every session, waiting items first, with the same buttons. The link carries your access token (see [SECURITY.md](../SECURITY.md)); the page keeps it for the browser tab only.

### From a terminal

```bash
airlock status                          # sessions, items, values, sources
airlock decide 3eb46c2d mask            # all waiting items of the session starting with 3eb46c2d
airlock decide 3eb46c2d allow --key 8bf232a2b8307606   # one item
```

### What each choice does

| Choice | Effect |
| --- | --- |
| Send as-is | the value goes out unchanged in this and later requests of the session |
| Mask | replaced by `[REDACTED:ask:<rule>]`; Claude sees the token, never the value |
| Block | the request fails with `pii_blocked`; Claude Code shows an API error for that turn |
| (no decision) | the rule's `on_timeout` applies after `ask.timeout` seconds (default 300) |

## Commands

| Command | What it does |
| --- | --- |
| `airlock init [--systemd]` | create config, rules, CA (and the user service) |
| `airlock serve` | run proxy and control API in the foreground (what the service runs) |
| `airlock run -- CMD ...` | run a command through airlock |
| `airlock add [--on-timeout D] [--case-sensitive] [--restart]` | add values to ask about, from a hidden prompt or stdin, comma-separated |
| `airlock status` | show held items |
| `airlock page` | print the browser page link, with your access token |
| `airlock decide SESSION allow\|mask\|block [--key K]` | decide items of a session (unique prefix is enough) |
| `airlock check FILE... \| - \| --text TEXT` | dry run: what would be held, masked or blocked, every LocalAI detection with its score, and timing. Nothing is sent to Claude |
| `airlock doctor` | check rules, permissions, CA, proxy, control API and LocalAI |

## Configuration

`~/.config/airlock/config.toml`. Any key can be overridden with an environment variable `AIRLOCK_<SECTION>_<KEY>`, e.g. `AIRLOCK_ASK_TIMEOUT=120`.

| Key | Default | Meaning |
| --- | --- | --- |
| `proxy.port` | `8444` | proxy listen port (loopback) |
| `proxy.hosts` | `["api.anthropic.com"]` | hosts whose `/v1/messages*` bodies are inspected |
| `control.port` | `8446` | control API and browser page (loopback) |
| `ask.rules` | `~/.local/share/airlock/private/ask-rules.toml` | ask rules file; refused unless owner-only |
| `ask.timeout` | `300` | seconds before a rule's `on_timeout` applies |
| `auto.rules` | `~/.config/airlock/auto-rules.toml` if present | local regex rules (see [rules.md](rules.md)) |
| `localai.url` | `http://127.0.0.1:8080` | LocalAI base URL |
| `localai.api_key_env` | `LOCALAI_API_KEY` | name of the env var holding the LocalAI key, if any |
| `localai.detectors` | `[]` | detector names; empty uses LocalAI's default |
| `localai.timeout` | `60` | seconds per LocalAI call |
| `localai.required` | `true` | block requests when LocalAI is unreachable |
| `localai.entities` | `[]` | act only on these entity types; empty acts on all. Types named by ask rules always count |
| `localai.min_score` | `0.0` | ignore detections scored below this |

After editing config or rules: `systemctl --user restart airlock`. Restarting forgets the current sessions' decisions.

The service does not see your shell's environment. Put environment settings it needs, such as `LOCALAI_API_KEY=...` or `AIRLOCK_ASK_TIMEOUT=120`, in `~/.config/airlock/env` (one `KEY=value` per line, `chmod 600` if it holds a key).

## Uninstall

```bash
systemctl --user disable --now airlock
rm ~/.config/systemd/user/airlock.service && systemctl --user daemon-reload
pipx uninstall localai-airlock
rm -rf ~/.config/airlock ~/.local/share/airlock ~/.local/state/airlock
```

In Claude Code: `/plugin uninstall airlock`. Remove the `claude` alias if you added one.
