# Security

## What airlock protects

airlock inspects request bodies sent to the hosts in `proxy.hosts` (default `api.anthropic.com`) on `/v1/messages` and `/v1/messages/*`. Values matched by ask rules wait for a decision; auto rules and LocalAI actions mask or block without asking. Any processing error blocks the request (fail closed).

## What it does not cover

- Hosts not listed in `proxy.hosts`; their traffic passes through as an opaque tunnel.
- Claude Code features that use other endpoints, such as connectors through `mcp-proxy.anthropic.com`, telemetry, or artifact publishing.
- Third-party MCP servers and web tools, which talk to their own services directly.
- Sessions not started with `airlock run`.
- Images, documents and thinking blocks are not scanned (thinking blocks are signed and must not change).
- Responses are not inspected.

## Local surfaces

- The proxy and control API listen on `127.0.0.1` only, so other machines cannot reach them. Loopback is shared by every user of the machine, so the control API also requires an access token on every call except a health check: a random value in `~/.local/share/airlock/private/control-token` (owner-only). The CLI reads that file, `airlock run` passes it to the Claude Code mod in its environment, and `airlock page` prints a browser link carrying it after `#`, which browsers never send over the network. airlock replaces the file if other users can read it.
- The control API also rejects non-loopback `Host`/`Origin` headers (against DNS rebinding) and needs `X-Airlock-Client: 1` on POSTs (against cross-site requests).
- The pane, browser page and `airlock status` show matched values in full, to you. Anything running as your user can read them, as it can read your files.
- "For all" in the pane and the page decides exactly the items on screen, never one that arrived since the last refresh.
- mitmproxy runs inside the airlock process with the addon attached directly; there is no script file it could drop or reload while running.
- If `localai.url` points to another machine, request text is sent there for detection. Use TLS and an API key in that case.

## Your ask rules file

`~/.local/share/airlock/private/ask-rules.toml` holds the very values you want kept private. airlock keeps it outside `~/.config`, which many people sync to dotfile repositories, in an owner-only folder (0700). airlock, `airlock doctor` and `airlock check` refuse to load it if group or other users can read it, as `ssh` does with keys. A hidden folder name would add nothing: any program running as you can read your files.

To stop Claude Code from reading the file through its Read tool, add a deny rule to `~/.claude/settings.json`:

```json
{ "permissions": { "deny": ["Read(~/.local/share/airlock/private/**)"] } }
```

This does not cover shell commands such as `cat`. Even then, if Claude reads the file, the values in it match your own ask rules, so airlock holds that request for you to decide.

## The CA key

`airlock init` creates a private CA in `~/.local/share/airlock/ca/` (key mode 0600). Anyone who can read the key can impersonate TLS servers to programs that trust it. `airlock run` trusts it only for the process it starts, through `NODE_EXTRA_CA_CERTS`. To rotate it, stop airlock, delete the `ca/` folder, and run `airlock init` again.

## Reporting a vulnerability

Please open a private security advisory on the GitHub repository rather than a public issue.
