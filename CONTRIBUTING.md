# Contributing

## Setup and checks

```bash
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/pytest                                   # Python tests (run in CI)
claude plugin test claude-code/airlock             # Claude Code mod tests (need the Claude CLI; not in CI)
claude plugin validate claude-code/airlock         # mod manifest, hooks module and types
python3 -I scripts/privacy_check.py .              # no personal paths or emails in the repo (run in CI)
```

Run the mod tests and validation yourself before sending a change to `claude-code/`.

## Layout

| Path | What |
| --- | --- |
| `src/airlock/` | the service: proxy addon, analysis, ledger, control API, CLI |
| `src/airlock/templates/` | files `airlock init` writes: config, ask rules, auto rules, systemd unit |
| `claude-code/airlock/` | the Claude Code mod (pane, band, `/airlock`) |
| `.claude-plugin/marketplace.json` | lets Claude Code install the mod from this repository |
| `tests/` | Python tests; fixtures in `tests/fixtures/` |
| `docs/` | usage, rules, design, troubleshooting |

[docs/design.md](docs/design.md) explains how the pieces fit.

## Rules for changes

- Write the failing test first, then the code.
- Use synthetic values only in tests and docs (`FAKE-ALPHA-SECRET-1234`, `alice@example.com`, `/home/alice`). Assemble key-shaped test tokens at runtime (`"gh" + "p_" + ...`) so no real-looking secret sits in the repository.
- Never log request bodies, header values or matched values.
- Keep edits byte-preserving: change only the JSON strings that need it.
- Fail closed: an error blocks the request, never forwards it unchecked.
