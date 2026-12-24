# Rules

airlock has two kinds of rules, plus the detections LocalAI makes.

| | Ask rules | Auto rules | LocalAI detections |
| --- | --- | --- | --- |
| File | `~/.local/share/airlock/private/ask-rules.toml` | `~/.config/airlock/auto-rules.toml` | LocalAI's detector config |
| Matches | a fixed substring, or a LocalAI entity type | a regular expression | entity types the detector finds |
| Action | **holds** the request until you decide | mask or block, without asking | the detector's own action (mask, block, allow), filtered by `localai.entities` and `localai.min_score` |
| Use for | values you want to see and decide about: names, codenames, client details | secrets that should never leave: keys, tokens, private keys | broad categories: emails, phone numbers |

Rule names must be unique across both files. After editing, run `systemctl --user restart airlock` (this forgets the current sessions' decisions).

## Ask rules

The quick way: `airlock add` asks for values (typing is hidden), separated by commas or new lines, and appends one rule per value.

```bash
airlock add                          # Values to ask about: ••••••   e.g. secret1, secret2, secret3
airlock add --on-timeout block       # if you don't decide in time: block (default: mask)
airlock add --case-sensitive         # match exact case (default: ignore case)
airlock add --restart                # restart airlock to apply (forgets current decisions)
printf '%s\n' "$VALUE" | airlock add  # from a pipe, e.g. a password manager
```

Values are never taken as arguments, so they stay out of shell history, and are never printed. Rules get neutral names (`ask_1`, `ask_2`, ...), because the name is what Claude sees in `[REDACTED:ask:<name>]`. Values already in the file are skipped. The file stays owner-only, and airlock checks the result loads before saving it.

To change a rule's options or name later, or to use entity rules, edit the file by hand. The full format:

```toml
[[rule]]
name = "project_codename"      # shown in the pane, and sent to Claude in the mask: keep it neutral
action = "ask"
substring = "Example Codename"
case_insensitive = true        # default true
on_timeout = "mask"            # allow | mask | block, applied if nobody decides in time

[[rule]]
name = "person_names"
action = "ask"
entity = "first_name"          # any LocalAI detection of this type
on_timeout = "mask"
```

- Each rule needs exactly one of `substring` or `entity`.
- **Substring** matches anywhere, even inside a longer word: `xxExample Codenameyy` matches. Spacing and punctuation must be exact; a value split across lines does not match.
- **Entity** names are your detector's, usually lowercase (`email`, `phone_number`, `first_name`, `last_name`, `street_address`, `city`, `date`, ...). Run `airlock check` on some text to see the names your detector uses. An entity named by an ask rule always counts, whatever `localai.entities` says.
- The file holds the very values you want kept private. airlock refuses to load it unless it is owner-only (`chmod 600`), and keeps it outside `~/.config` so dotfile syncing cannot pick it up.

### Choosing `on_timeout`

| `on_timeout` | Use when |
| --- | --- |
| `mask` | the safe default: work continues, the value never leaves |
| `block` | the value must never leave and Claude should stop rather than continue without it |
| `allow` | the value is usually fine and you only want a chance to stop it |

The timeout is `[ask] timeout` in `config.toml` (default 300 seconds).

## Auto rules

```toml
[[rule]]
name = "github_token"
pattern = '(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{20,}'
action = "mask"              # mask | block
flags = []                   # optional: "dotall", "ignorecase", "multiline"
```

- Patterns are Python regular expressions. Use single-quoted TOML strings so backslashes stay literal.
- Add a boundary check such as `(?<![A-Za-z0-9_-])` before a prefix, or ordinary words match: without it `sk-[A-Za-z0-9_-]{20,}` matches `risk-management-framework`.
- Prefer `mask`: the value stays local either way, but `block` fails the whole Claude turn, and every retry of it.
- An auto `block` stops the request before LocalAI is called.

`airlock init` installs a set of generic patterns: Anthropic, OpenAI, GitHub, GitLab, Hugging Face, npm, AWS, Google, Slack and Stripe credentials, JWTs, bearer tokens, `user:password@` in URLs, private key blocks (even cut off), and private IPv4/IPv6 addresses. Loopback (`127.0.0.0/8`, `::1`) is deliberately left alone: it reveals nothing and local development needs it. The patterns are tested against real-shaped fake tokens and against everyday text that must not match (`tests/test_example_rules.py`).

## Tuning LocalAI detections

Broad detectors flag a lot: dates, times, URLs, user names, words in code. Start narrow and widen with evidence:

```toml
[localai]
entities = ["email", "phone_number"]
min_score = 0.95
```

Then check text typical of your work:

```bash
airlock check src/*.py README.md
airlock check --text "Reach Jane Doe at jane@example.org or +1 415 555 0134"
```

```
localai  first_name  1:7  Jane  score 1.00  (ignored: not in entities)
localai  email  1:22  jane@example.org  score 1.00  (mask)
localai  phone_number  1:42  +1 415 555 0134  score 1.00  (mask)
detection took 96 ms (60 bytes)
```

Every detection is listed with its score and either its action or the reason it was ignored. Add an entity to `entities` (or make it an ask rule) when it catches what you want without noise in your own text.

## What is checked

Message text, tool inputs, tool results and the system prompt of `POST /v1/messages*` requests to `proxy.hosts`. Not checked: structural JSON fields, thinking blocks, images and documents, Claude Code's signed billing line, responses, and any other host or endpoint. See [SECURITY.md](../SECURITY.md).
