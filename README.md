# localai-airlock

**airlock** holds Claude Code's API requests when they contain values you flagged, shows you the value and where it came from, and lets you decide **once per session**: send it as-is, mask it, or block it. It is an add-on to [LocalAI](https://localai.io): detection runs on your LocalAI PII detectors plus airlock's own rules, and everything stays on your machine.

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
2. client_email  jane@example.org
…
```

*The airlock pane in Claude Code. The same decisions are available in a browser page (`airlock page`) and from the command line.*

## Why

- **One decision covers the whole session.** The main agent, every subagent, background calls and retries all wait on the same item. Decide once; the session never asks about that value again.
- **You see what you are approving:** the full value, the rule, where it came from (your prompt, a tool result such as `Read · notes.txt`, Claude's text, the system prompt) and the text around it.
- **Fails closed.** If LocalAI is down or anything goes wrong, the request is blocked, never sent unchecked.
- **Changes only what it must.** Masked spans become `[REDACTED:<source>:<name>]`; every other byte, including signed thinking blocks, is forwarded unchanged.
- **Common secrets are masked without asking:** API keys, tokens, private keys, credentials in URLs and private network addresses, wherever they appear in messages, tool calls and results, or the system prompt. See [SECURITY.md](SECURITY.md) for what is not inspected.

LocalAI's own proxy and PII middleware mask or block automatically; airlock adds the human decision, per-session consolidation, and a pane inside Claude Code. It uses LocalAI's `/api/pii/analyze` and follows its conventions.

## Quick start (Linux)

```bash
pipx install git+https://github.com/whyzgeek/localai-airlock
airlock init --systemd                                   # config, rules, private CA, user service
$EDITOR ~/.config/airlock/config.toml                    # [localai] url, detectors
$EDITOR ~/.local/share/airlock/private/ask-rules.toml    # the values to ask about
systemctl --user restart airlock && airlock doctor       # every line should say ok
```

In Claude Code, install the pane once:

```
/plugin install airlock --marketplace whyzgeek/localai-airlock
```

Then start Claude Code through airlock:

```bash
alias claude='airlock run -- claude'
```

Try it: send a prompt containing a value from your ask rules. The pane opens; `/airlock` reopens it.

Requires Python 3.12+, systemd, LocalAI with a PII detector, and Claude Code. Tested with LocalAI v5.3.0 and Claude Code 2.1.354.

## Documentation

- [Usage](docs/usage.md): install, deciding (pane, keys, browser, CLI), commands, configuration, uninstall
- [Rules](docs/rules.md): ask rules, auto rules, tuning LocalAI with `airlock check`
- [Design](docs/design.md): how a request flows, sessions, the ledger, server-side threads
- [Troubleshooting and FAQ](docs/troubleshooting.md), including known limitations
- [Security](SECURITY.md): what is and is not inspected, the private CA, the rules file
- [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

## License

MIT
