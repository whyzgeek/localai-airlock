"""airlock command line: init, serve, run, status, decide, doctor."""
from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import socket
import subprocess
import sys
import time
from importlib import resources
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import quote

from airlock.config import Config, load_config

DECISIONS = ("allow", "mask", "block")
CA_CERT = "mitmproxy-ca-cert.pem"
CA_KEY = "mitmproxy-ca.pem"
HTTP_TIMEOUT = 5.0


class CLIError(Exception):
    def __init__(self, message: str, code: int = 1):
        super().__init__(message)
        self.code = code


# -- helpers -----------------------------------------------------------------

def _template(name: str) -> str:
    return resources.files("airlock").joinpath("templates", name).read_text(encoding="utf-8")


def _port_open(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            return True
    except OSError:
        return False


def _token(cfg: Config) -> str:
    try:
        return cfg.token_path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise CLIError(f"airlock is not running (no control token at {cfg.token_path})") from exc


def _api(cfg: Config, method: str, path: str, payload: dict | None = None) -> Any:
    conn = http.client.HTTPConnection("127.0.0.1", cfg.control.port, timeout=HTTP_TIMEOUT)
    headers = {"Accept": "application/json"}
    if path != "/api/v1/health":
        headers["X-Airlock-Token"] = _token(cfg)
    body = None
    if payload is not None:
        body = json.dumps(payload).encode()
        headers.update({"Content-Type": "application/json", "X-Airlock-Client": "1"})
    try:
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read(1024 * 1024)
    except OSError as exc:
        raise CLIError(f"airlock is not running (control API on port {cfg.control.port})") from exc
    finally:
        conn.close()
    if resp.status == 401:
        raise CLIError(f"control API refused the token in {cfg.token_path}; restart airlock or check the file")
    if resp.status != 200:
        raise CLIError(f"control API returned HTTP {resp.status}")
    return json.loads(raw)


def _printable(value: Any) -> str:
    return "".join(c if c.isprintable() else " " for c in str(value))


def _source_line(src: dict) -> str:
    return " · ".join(x for x in (src["kind"].replace("_", " "), src.get("tool"), src.get("tool_input")) if x)


def _ca_dir(cfg: Config) -> Path:
    return cfg.data_dir / "ca"


# -- commands ----------------------------------------------------------------

def cmd_init(cfg: Config, systemd: bool, runner: Callable[[list[str]], int]) -> int:
    for d in (cfg.config_dir, cfg.data_dir, cfg.state_dir, _ca_dir(cfg)):
        d.mkdir(parents=True, exist_ok=True)
        d.chmod(0o700)
    cfg.ask.rules.parent.mkdir(parents=True, exist_ok=True)
    if cfg.ask.rules.parent == cfg.token_path.parent:
        cfg.ask.rules.parent.chmod(0o700)  # only airlock's own folder; never one the user pointed at
    from airlock.control import ensure_token
    ensure_token(cfg.token_path)
    targets = (("config.toml", cfg.config_dir / "config.toml"), ("ask-rules.toml", cfg.ask.rules),
               ("auto-rules.toml", cfg.config_dir / "auto-rules.toml"))
    for name, target in targets:
        if not target.exists():
            target.write_text(_template(name), encoding="utf-8")
            target.chmod(0o600)
            print(f"wrote {target}")
    if not (_ca_dir(cfg) / CA_CERT).exists():
        from mitmproxy.certs import CertStore
        old = os.umask(0o077)
        try:
            CertStore.from_store(_ca_dir(cfg), "mitmproxy", 2048)
        finally:
            os.umask(old)
        print(f"generated CA in {_ca_dir(cfg)}")
    (_ca_dir(cfg) / CA_KEY).chmod(0o600)
    if systemd:
        unit_dir = cfg.config_dir.parent / "systemd" / "user"
        unit_dir.mkdir(parents=True, exist_ok=True)
        unit = _template("airlock.service").format(python=sys.executable, log=cfg.state_dir / "airlock.log",
                                                   envfile=cfg.config_dir / "env")
        (unit_dir / "airlock.service").write_text(unit, encoding="utf-8")
        for argv in (["systemctl", "--user", "daemon-reload"], ["systemctl", "--user", "enable", "--now", "airlock"]):
            if runner(argv) != 0:
                raise CLIError(f"failed: {' '.join(argv)}")
        print(f"installed and started {unit_dir / 'airlock.service'}")
    return 0


def build_master(cfg: Config, addon: Any = None):
    """mitmproxy with the airlock addon attached in-process.

    No `-s` script: mitmproxy watches scripts and drops or reloads them when the file changes,
    which (during an upgrade or uninstall) would leave the proxy decrypting with no inspection.
    Must be called with an event loop running.
    """
    from mitmproxy.options import Options
    from mitmproxy.tools.dump import DumpMaster

    hosts = "|".join(re.escape(h) for h in cfg.proxy.hosts)
    opts = Options(listen_host="127.0.0.1", listen_port=cfg.proxy.port,
                   allow_hosts=[f"^(?:{hosts}):443$"], confdir=str(_ca_dir(cfg)))
    master = DumpMaster(opts, with_termlog=True, with_dumper=False)
    master.options.update(termlog_verbosity="warn")
    if addon is None:
        from airlock.addon import AirlockAddon
        addon = AirlockAddon(cfg)
    master.addons.add(addon)
    return master


def cmd_serve(cfg: Config) -> int:
    import asyncio

    async def main() -> None:
        await build_master(cfg).run()

    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
    return 0


def cmd_run(cfg: Config, command: list[str], env: Mapping[str, str], execve: Callable, ready: Callable[[int], bool],
            runner: Callable[[list[str]], int], sleep: Callable[[float], None]) -> int:
    if not command:
        raise CLIError("usage: airlock run -- <command> [args...]", 2)
    ca = _ca_dir(cfg) / CA_CERT
    if not ca.exists():
        raise CLIError("CA certificate missing; run `airlock init` first")
    if not ready(cfg.proxy.port):
        runner(["systemctl", "--user", "start", "airlock"])
        for _ in range(20):
            if ready(cfg.proxy.port):
                break
            sleep(0.25)
        else:
            raise CLIError(f"airlock proxy is not running on port {cfg.proxy.port}; refusing to start without it")
    proxy = f"http://127.0.0.1:{cfg.proxy.port}"
    new_env = dict(env)
    for name in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"):
        new_env[name] = new_env[name.lower()] = proxy
    new_env["NO_PROXY"] = new_env["no_proxy"] = "127.0.0.1,localhost,::1"
    new_env["NODE_EXTRA_CA_CERTS"] = str(ca)
    new_env["AIRLOCK_SESSION"] = "1"
    new_env["AIRLOCK_CONTROL_PORT"] = str(cfg.control.port)
    new_env["AIRLOCK_CONTROL_TOKEN"] = _token(cfg)
    return execve(command[0], command, new_env) or 0


def cmd_status(cfg: Config) -> int:
    sessions = _api(cfg, "GET", "/api/v1/sessions")["sessions"]
    if not sessions:
        print("Nothing held.")
        return 0
    for summary in sessions:
        detail = _api(cfg, "GET", f"/api/v1/sessions/{quote(summary['session'], safe='')}")
        print(f"session {_printable(summary['session'][:8])}: {summary['pending']} pending, "
              f"{summary['decided']} decided, {summary['held']} requests held")
        for f in detail["findings"]:
            state = (f"{int(f['seconds_left'])}s left, on timeout: {f['on_timeout']}" if f["decision"] is None
                     else f"decided: {f['decision']} ({f['decided_by']})")
            print(f"  [{f['key']}] {_printable(f['rule'])}: {_printable(f['value'])}  ({state})")
            if f["sources"]:
                print(f"      from {_printable(_source_line(f['sources'][-1]))}")
    return 0


def cmd_page(cfg: Config) -> int:
    """Print the browser page link; the token rides in the fragment, which browsers never send."""
    _api(cfg, "GET", "/api/v1/sessions")  # fails clearly if airlock is down or the token is stale
    print(f"http://127.0.0.1:{cfg.control.port}/#token={_token(cfg)}")
    return 0


def cmd_decide(cfg: Config, prefix: str, decision: str, key: str | None) -> int:
    sessions = [s["session"] for s in _api(cfg, "GET", "/api/v1/sessions")["sessions"]]
    matches = [s for s in sessions if s.startswith(prefix)]
    if not matches:
        raise CLIError(f"no session starts with {prefix!r}", 2)
    if len(matches) > 1:
        raise CLIError(f"session prefix {prefix!r} is ambiguous ({len(matches)} sessions)", 2)
    payload = {"decisions": {key: decision}} if key else {"all": decision}
    result = _api(cfg, "POST", f"/api/v1/sessions/{quote(matches[0], safe='')}/decisions", payload)
    print(f"applied {result['applied']} decision(s): {decision}")
    return 0


def cmd_doctor(cfg: Config, env: Mapping[str, str]) -> int:
    from airlock.detect import LocalAIClient
    from airlock.json_spans import UnsafeRequest
    from airlock.rules import load_rules

    results: list[tuple[bool, str, str]] = []
    try:
        rules = load_rules(cfg.ask.rules if cfg.ask.rules and cfg.ask.rules.exists() else None, cfg.auto.rules,
                           private=True)
        results.append((True, "rules", f"{len(rules.ask)} ask, {len(rules.auto)} auto ({cfg.ask.rules})"))
    except (OSError, ValueError) as exc:
        results.append((False, "rules", str(exc)))
    private_dir = cfg.ask.rules.parent
    if private_dir.exists():
        mode = private_dir.stat().st_mode & 0o777
        results.append((not mode & 0o077, "private", f"{private_dir} mode {oct(mode)}"))
    old = cfg.config_dir / "ask-rules.toml"
    if old.exists() and old != cfg.ask.rules:
        results.append((False, "old-rules", f"found {old}; move it to {cfg.ask.rules} (chmod 600)"))
    key = _ca_dir(cfg) / CA_KEY
    if (_ca_dir(cfg) / CA_CERT).exists() and key.exists():
        mode = key.stat().st_mode & 0o777
        results.append((mode == 0o600, "ca", f"key mode {oct(mode)}"))
    else:
        results.append((False, "ca", "missing; run `airlock init`"))
    results.append((_port_open(cfg.proxy.port), "proxy", f"127.0.0.1:{cfg.proxy.port}"))
    try:
        _api(cfg, "GET", "/api/v1/health")
        results.append((True, "control", f"127.0.0.1:{cfg.control.port}"))
    except CLIError as exc:
        results.append((False, "control", str(exc)))
    try:
        client = LocalAIClient(cfg.localai.url, env.get(cfg.localai.api_key_env) or None,
                               cfg.localai.detectors, min(cfg.localai.timeout, 10))
        client.analyze_many(["airlock doctor check"])
        results.append((True, "localai", cfg.localai.url))
    except (UnsafeRequest, ValueError) as exc:
        results.append((False, "localai", f"{cfg.localai.url}: {exc}"))
    for ok, name, detail in results:
        print(f"{'ok  ' if ok else 'FAIL'} {name}: {detail}")
    return 0 if all(ok for ok, _, _ in results) else 1


def _line_col(text: str, offset: int) -> str:
    line = text.count("\n", 0, offset) + 1
    col = offset - (text.rfind("\n", 0, offset) + 1) + 1
    return f"{line}:{col}"


def _toml_string(value: str) -> str:
    """A TOML basic string; control characters escaped so any value round-trips."""
    out = []
    for ch in value:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append(f"\\u{ord(ch):04X}")
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def _read_values() -> list[str]:
    """Values from a hidden prompt (terminal) or stdin, never argv, so they stay out of shell history."""
    if sys.stdin.isatty():
        import getpass
        raw = getpass.getpass("Values to ask about (comma-separated, typing is hidden): ")
    else:
        raw = sys.stdin.read()
    return [v.strip() for v in re.split(r"[,\n]", raw) if v.strip()]


def cmd_add(cfg: Config, on_timeout: str, case_sensitive: bool, restart: bool,
            runner: Callable[[list[str]], int]) -> int:
    """Append one ask rule per value to the private rules file, with neutral names (ask_1, ask_2, ...)."""
    from airlock.rules import load_rules

    path = cfg.ask.rules
    existing = load_rules(path, None, private=True).ask if path.exists() else []
    values = _read_values()
    if not values:
        raise CLIError("no values given", 2)

    def norm(v: str) -> str:
        return v if case_sensitive else v.casefold()

    seen = {norm(r.substring) for r in existing if r.substring}
    taken = {r.name for r in existing}
    numbers = [int(m.group(1)) for n in taken if (m := re.fullmatch(r"ask_(\d+)", n))]
    next_number = max(numbers, default=0) + 1
    blocks, skipped = [], 0
    for value in values:
        if norm(value) in seen:
            skipped += 1
            continue
        seen.add(norm(value))
        while f"ask_{next_number}" in taken:
            next_number += 1
        name = f"ask_{next_number}"
        taken.add(name)
        next_number += 1
        blocks.append(f'\n[[rule]]\nname = "{name}"\naction = "ask"\nsubstring = {_toml_string(value)}\n'
                      f'case_insensitive = {"false" if case_sensitive else "true"}\non_timeout = "{on_timeout}"\n')
    if blocks:
        old = path.read_text(encoding="utf-8") if path.exists() else (
            "# airlock ask rules: values to hold for your decision. Keep this file owner-only (chmod 600).\n"
            "# Rule format: docs/rules.md. `airlock add` appends to this file.\n")
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(old.rstrip("\n") + "\n" + "".join(blocks))
        try:
            load_rules(tmp, None, private=True)  # never leave a file the service cannot load
        except ValueError as exc:
            tmp.unlink()
            raise CLIError(f"generated rules did not load ({exc}); {path} is unchanged", 1) from exc
        os.replace(tmp, path)
    print(f"added {len(blocks)}, skipped {skipped} already present ({path})")
    if blocks and restart:
        if runner(["systemctl", "--user", "restart", "airlock"]) != 0:
            raise CLIError("rules saved, but restarting airlock failed: systemctl --user restart airlock")
        print("airlock restarted")
    elif blocks:
        print("apply with: systemctl --user restart airlock (or rerun with --restart)")
    return 0


def cmd_check(cfg: Config, sources: list[str], text: str | None, env: Mapping[str, str], client: Any) -> int:
    """Dry run: what would airlock hold, mask or block in this text? Nothing is sent to Claude."""
    from airlock.detect import LocalAIClient
    from airlock.json_spans import UnsafeRequest
    from airlock.pipeline import ignored_reason
    from airlock.rules import load_rules

    if text is None:
        if not sources:
            raise CLIError("usage: airlock check FILE... | - | --text TEXT", 2)
        parts = []
        for src in sources:
            try:
                parts.append(sys.stdin.read() if src == "-" else Path(src).read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError) as exc:
                raise CLIError(f"cannot read {src}: {exc}", 2) from exc
        text = "\n".join(parts)
    ask_path = cfg.ask.rules if cfg.ask.rules and cfg.ask.rules.exists() else None
    rules = load_rules(ask_path, cfg.auto.rules, private=True)
    if client is None:
        client = LocalAIClient(cfg.localai.url, env.get(cfg.localai.api_key_env) or None,
                               cfg.localai.detectors, cfg.localai.timeout)

    lines: list[tuple[int, str]] = []
    for rule in rules.ask:
        for start, end in rule.find_spans(text) if rule.substring else []:
            lines.append((start, f"ask   {rule.name}  {_line_col(text, start)}  {_printable(text[start:end])}"
                                 f"  (holds; if you don't decide: {rule.on_timeout})"))
    for rule in rules.auto:
        for m in rule.regex.finditer(text):
            lines.append((m.start(), f"auto  {rule.name}  {_line_col(text, m.start())}  {_printable(m.group())}"
                                     f"  ({rule.action})"))
    failed = None
    started = time.monotonic()
    try:
        detections = client.analyze_many([text])[0]
    except UnsafeRequest as exc:
        detections, failed = [], str(exc)
    took = (time.monotonic() - started) * 1000
    for d in detections:
        value = _printable(text[d.start:d.end])
        where = _line_col(text, d.start)
        asked = [r for r in rules.ask if r.entity and r.entity.upper() == d.entity_type.upper()]
        reason = ignored_reason(d, rules, cfg.localai.entities, cfg.localai.min_score)
        if asked and reason is None:
            lines.append((d.start, f"ask   {asked[0].name}  {where}  {value}"
                                   f"  (holds; if you don't decide: {asked[0].on_timeout})"))
        outcome = f"ignored: {reason}" if reason else d.action
        lines.append((d.start, f"localai  {d.entity_type}  {where}  {value}  score {d.score:.2f}  ({outcome})"))
    for _, line in sorted(lines, key=lambda item: item[0]):
        print(line)
    if not lines:
        print("nothing would be held, masked or blocked")
    if failed:
        print(f"airlock: LocalAI unavailable ({failed}); only airlock's own rules were checked", file=sys.stderr)
        return 1
    print(f"detection took {took:.0f} ms ({len(text.encode())} bytes)")
    return 0


# -- entry -------------------------------------------------------------------

def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="airlock", description="Hold AI-client requests for your approval.")
    sub = parser.add_subparsers(dest="command", required=True)
    init = sub.add_parser("init", help="create config, example rules and the CA")
    init.add_argument("--systemd", action="store_true", help="install and start the systemd user service")
    sub.add_parser("serve", help="run the proxy and control API in the foreground")
    run = sub.add_parser("run", help="run a command through airlock, e.g. airlock run -- claude")
    run.add_argument("argv", nargs=argparse.REMAINDER)
    sub.add_parser("status", help="show held findings")
    sub.add_parser("page", help="print the link to the browser page (includes your access token)")
    decide = sub.add_parser("decide", help="decide findings of a session")
    decide.add_argument("session", help="session id or unique prefix")
    decide.add_argument("decision", choices=DECISIONS)
    decide.add_argument("--key", help="one finding key (default: all pending)")
    sub.add_parser("doctor", help="check the installation")
    add = sub.add_parser("add", help="add values to ask about (read from a hidden prompt or stdin, comma-separated)")
    add.add_argument("--on-timeout", choices=DECISIONS, default="mask",
                     help="what happens if you don't decide in time (default: mask)")
    add.add_argument("--case-sensitive", action="store_true", help="match exact case (default: ignore case)")
    add.add_argument("--restart", action="store_true", help="restart airlock to apply (forgets current decisions)")
    check = sub.add_parser("check", help="dry run: show what would be held, masked or blocked in some text")
    check.add_argument("files", nargs="*", help="files to check, or - for standard input")
    check.add_argument("--text", help="check this text instead of files")
    return parser


def _default_runner(argv: list[str]) -> int:
    try:
        return subprocess.run(argv, timeout=20, check=False).returncode
    except (OSError, subprocess.TimeoutExpired):
        return 1


def main(
    argv: Sequence[str] | None = None,
    env: Mapping[str, str] | None = None,
    *,
    execve: Callable = os.execvpe,
    runner: Callable[[list[str]], int] = _default_runner,
    ready: Callable[[int], bool] = _port_open,
    sleep: Callable[[float], None] = time.sleep,
    client: Any = None,
) -> int:
    env = os.environ if env is None else env
    args = _parser().parse_args(argv)
    try:
        cfg = load_config(None, env=env)
        if args.command == "init":
            return cmd_init(cfg, args.systemd, runner)
        if args.command == "serve":
            return cmd_serve(cfg)
        if args.command == "run":
            command = args.argv[1:] if args.argv[:1] == ["--"] else args.argv
            return cmd_run(cfg, command, env, execve, ready, runner, sleep)
        if args.command == "status":
            return cmd_status(cfg)
        if args.command == "page":
            return cmd_page(cfg)
        if args.command == "decide":
            return cmd_decide(cfg, args.session, args.decision, args.key)
        if args.command == "add":
            return cmd_add(cfg, args.on_timeout, args.case_sensitive, args.restart, runner)
        if args.command == "check":
            return cmd_check(cfg, args.files, args.text, env, client)
        return cmd_doctor(cfg, env)
    except CLIError as exc:
        print(f"airlock: {exc}", file=sys.stderr)
        return exc.code
    except ValueError as exc:
        print(f"airlock: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
