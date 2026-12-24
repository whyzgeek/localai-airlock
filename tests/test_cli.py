import json
import stat

import pytest

from airlock import cli
from airlock.config import load_config
from airlock.control import ControlServer
from airlock.ledger import Ledger
from airlock.scan import Hit, Source


@pytest.fixture
def env(tmp_path):
    return {"HOME": str(tmp_path), "XDG_CONFIG_HOME": str(tmp_path / "cfg"),
            "XDG_DATA_HOME": str(tmp_path / "data"), "XDG_STATE_HOME": str(tmp_path / "state"),
            "PATH": "/usr/bin:/bin"}


def test_init_creates_dirs_config_rules_and_ca(env, tmp_path):
    assert cli.main(["init"], env=env) == 0
    cfg = load_config(None, env=env)
    assert (cfg.config_dir / "config.toml").exists()
    assert cfg.ask.rules == cfg.data_dir / "private" / "ask-rules.toml"
    assert stat.S_IMODE(cfg.ask.rules.stat().st_mode) == 0o600
    assert stat.S_IMODE(cfg.ask.rules.parent.stat().st_mode) == 0o700
    assert not (cfg.config_dir / "ask-rules.toml").exists()
    assert cfg.auto.rules == cfg.config_dir / "auto-rules.toml"
    assert cfg.auto.rules.exists()
    assert (cfg.data_dir / "ca" / "mitmproxy-ca-cert.pem").exists()
    key = cfg.data_dir / "ca" / "mitmproxy-ca.pem"
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    for d in (cfg.config_dir, cfg.data_dir, cfg.state_dir):
        assert stat.S_IMODE(d.stat().st_mode) == 0o700


def test_init_does_not_overwrite(env):
    cli.main(["init"], env=env)
    cfg = load_config(None, env=env)
    (cfg.config_dir / "config.toml").write_text("[proxy]\nport = 9999\n")
    cli.main(["init"], env=env)
    assert "9999" in (cfg.config_dir / "config.toml").read_text()


def test_init_systemd_writes_unit_and_enables(env, tmp_path):
    calls = []
    assert cli.main(["init", "--systemd"], env=env, runner=lambda argv: calls.append(argv) or 0) == 0
    unit = (tmp_path / "cfg" / "systemd" / "user" / "airlock.service").read_text()
    assert "-m airlock serve" in unit and "Restart=always" in unit
    assert ["systemctl", "--user", "enable", "--now", "airlock"] in calls


def test_run_sets_env_and_execs(env):
    cli.main(["init"], env=env)
    seen = {}

    def fake_exec(file, args, new_env):
        seen.update(file=file, args=args, env=new_env)
        return 0

    rc = cli.main(["run", "--", "claude", "-p", "hi"], env=env, execve=fake_exec, ready=lambda port: True)
    assert rc == 0
    assert seen["args"] == ["claude", "-p", "hi"]
    assert seen["env"]["HTTPS_PROXY"] == "http://127.0.0.1:8444"
    assert seen["env"]["https_proxy"] == "http://127.0.0.1:8444"
    assert seen["env"]["NODE_EXTRA_CA_CERTS"].endswith("mitmproxy-ca-cert.pem")
    assert seen["env"]["NO_PROXY"] == "127.0.0.1,localhost,::1"
    assert seen["env"]["AIRLOCK_SESSION"] == "1"
    assert seen["env"]["AIRLOCK_CONTROL_PORT"] == "8446"
    assert seen["env"]["AIRLOCK_CONTROL_TOKEN"] == load_config(None, env=env).token_path.read_text().strip()


def test_run_refuses_when_proxy_down(env, capsys):
    cli.main(["init"], env=env)
    rc = cli.main(["run", "--", "claude"], env=env, execve=lambda *a: pytest.fail("must not exec"),
                  ready=lambda port: False, runner=lambda argv: 1, sleep=lambda s: None)
    assert rc == 1
    assert "refusing" in capsys.readouterr().err


@pytest.fixture
def control(env):
    ledger = Ledger(timeout_seconds=300)
    src = Source("tool_result", "Bash", '{"command":"cat notes.txt"}', 1, "b", "a")
    ledger.observe("abcd1234-0000", "main", [Hit("k1", "alpha", "FAKE-ALPHA-SECRET-1234", "mask", src, ("m",), 0, 1),
                                             Hit("k2", "beta", "FAKE-2", "block", src, ("m",), 0, 1)])
    ledger.observe("abff5678-0000", "main", [])
    from airlock.control import ensure_token
    token = ensure_token(load_config(None, env=env).token_path)
    server = ControlServer(ledger, port=0, token=token)
    server.start()
    yield ledger, {**env, "AIRLOCK_CONTROL_PORT": str(server.port)}
    server.close()


def test_status_prints_value_and_source(control, capsys):
    _, cenv = control
    assert cli.main(["status"], env=cenv) == 0
    out = capsys.readouterr().out
    assert "abcd1234" in out and "FAKE-ALPHA-SECRET-1234" in out
    assert "tool result · Bash" in out and "on timeout: mask" in out


def test_decide_all_posts_all(control):
    ledger, cenv = control
    assert cli.main(["decide", "abcd", "mask"], env=cenv) == 0
    assert {f["decision"] for f in ledger.snapshot("abcd1234-0000")["findings"]} == {"mask"}


def test_decide_key_posts_one(control):
    ledger, cenv = control
    assert cli.main(["decide", "abcd", "allow", "--key", "k1"], env=cenv) == 0
    decisions = {f["key"]: f["decision"] for f in ledger.snapshot("abcd1234-0000")["findings"]}
    assert decisions == {"k1": "allow", "k2": None}


def test_session_prefix_ambiguous_errors(control, capsys):
    _, cenv = control
    assert cli.main(["decide", "ab", "mask"], env=cenv) == 2
    assert "ambiguous" in capsys.readouterr().err


def test_status_when_control_down(env, capsys):
    assert cli.main(["status"], env={**env, "AIRLOCK_CONTROL_PORT": "1"}) == 1
    assert "airlock is not running" in capsys.readouterr().err


def test_doctor_reports_localai_down(env, capsys):
    cli.main(["init"], env=env)
    denv = {**env, "AIRLOCK_LOCALAI_URL": "http://127.0.0.1:1", "AIRLOCK_PROXY_PORT": "1", "AIRLOCK_CONTROL_PORT": "1"}
    assert cli.main(["doctor"], env=denv) == 1
    out = capsys.readouterr().out
    assert "FAIL localai" in out
    assert "ok   ca" in out


def test_python_m_airlock_runs():
    import subprocess
    import sys
    result = subprocess.run([sys.executable, "-m", "airlock", "--help"], capture_output=True, text=True, timeout=30)
    assert result.returncode == 0 and "airlock" in result.stdout


class FakeLocalAI:
    def __init__(self, detections=None, fail=False):
        self.detections = detections or []
        self.fail = fail

    def analyze_many(self, texts):
        from airlock.json_spans import UnsafeRequest
        if self.fail:
            raise UnsafeRequest("LocalAI request failed: connection refused")
        return [list(self.detections) for _ in texts]


def check_env(env, tmp_path):
    cfg_dir = tmp_path / "cfg" / "airlock"
    cfg_dir.mkdir(parents=True)
    private = tmp_path / "data" / "airlock" / "private"
    private.mkdir(parents=True)
    (private / "ask-rules.toml").write_text(
        '[[rule]]\nname = "sample_alpha"\naction = "ask"\nsubstring = "FAKE-ALPHA-SECRET-1234"\non_timeout = "mask"\n')
    (private / "ask-rules.toml").chmod(0o600)
    (cfg_dir / "auto-rules.toml").write_text(
        '[[rule]]\nname = "fake_token"\npattern = \'FAKETOK-[0-9]+\'\naction = "mask"\n')
    return {**env, "AIRLOCK_AUTO_RULES": str(cfg_dir / "auto-rules.toml"),
            "AIRLOCK_LOCALAI_ENTITIES": "email,phone_number", "AIRLOCK_LOCALAI_MIN_SCORE": "0.95"}


TEXT = "line one\nkey FAKE-ALPHA-SECRET-1234 and FAKETOK-42\nmail alice@example.com call 555-0100 on 2026-01-02\n"


def test_check_reports_rules_and_localai(env, tmp_path, capsys):
    from airlock.detect import Detection
    start = TEXT.index("alice@")
    dets = [Detection("email", "ner", start, start + 17, 0.99, "mask"),
            Detection("phone_number", "ner", TEXT.index("555"), TEXT.index("555") + 8, 0.80, "mask"),
            Detection("date", "ner", TEXT.index("2026"), TEXT.index("2026") + 10, 1.0, "mask")]
    f = tmp_path / "sample.txt"
    f.write_text(TEXT)
    rc = cli.main(["check", str(f)], env=check_env(env, tmp_path), client=FakeLocalAI(dets))
    out = capsys.readouterr().out
    assert rc == 0
    assert "ask   sample_alpha  2:5  FAKE-ALPHA-SECRET-1234  (holds; if you don't decide: mask)" in out
    assert "auto  fake_token  2:32  FAKETOK-42  (mask)" in out
    assert "localai  email  3:6  alice@example.com  score 0.99  (mask)" in out
    assert "localai  phone_number  3:29  555-0100  score 0.80  (ignored: score below 0.95)" in out
    assert "localai  date  3:41  2026-01-02  score 1.00  (ignored: not in entities)" in out
    assert "detection took" in out


def test_check_reads_stdin(env, tmp_path, capsys, monkeypatch):
    import io
    monkeypatch.setattr("sys.stdin", io.StringIO("x FAKE-ALPHA-SECRET-1234 y"))
    rc = cli.main(["check", "-"], env=check_env(env, tmp_path), client=FakeLocalAI())
    assert rc == 0 and "sample_alpha  1:3" in capsys.readouterr().out


def test_check_text_option_and_nothing_found(env, tmp_path, capsys):
    rc = cli.main(["check", "--text", "nothing to see"], env=check_env(env, tmp_path), client=FakeLocalAI())
    assert rc == 0 and "nothing would be held, masked or blocked" in capsys.readouterr().out


def test_check_localai_down_still_reports_rules(env, tmp_path, capsys):
    rc = cli.main(["check", "--text", "FAKE-ALPHA-SECRET-1234"], env=check_env(env, tmp_path),
                  client=FakeLocalAI(fail=True))
    out = capsys.readouterr()
    assert rc == 1
    assert "sample_alpha" in out.out
    assert "LocalAI unavailable" in out.err


def test_check_refuses_ask_rules_others_can_read(env, tmp_path, capsys):
    e = check_env(env, tmp_path)
    (tmp_path / "data" / "airlock" / "private" / "ask-rules.toml").chmod(0o644)
    assert cli.main(["check", "--text", "x"], env=e, client=FakeLocalAI()) == 2
    assert "readable by other users" in capsys.readouterr().err


def test_doctor_flags_old_ask_rules_location(env, tmp_path, capsys):
    cli.main(["init"], env=env)
    old = tmp_path / "cfg" / "airlock" / "ask-rules.toml"
    old.write_text("")
    cli.main(["doctor"], env=env)
    out = capsys.readouterr().out
    assert "FAIL old-rules" in out and "move it to" in out


def test_serve_builds_master_in_process_without_scripts(env):
    # A watched -s script can be removed or reloaded under a running proxy, leaving it decrypting
    # traffic with no inspection. airlock attaches its addon object directly instead.
    import asyncio

    class Marker:
        name = "marker"

    async def main():
        cfg = load_config(None, env=env)
        marker = Marker()
        master = cli.build_master(cfg, addon=marker)
        try:
            assert marker in master.addons.chain
            assert list(master.options.scripts) == []
            assert master.options.listen_host == "127.0.0.1"
            assert master.options.listen_port == cfg.proxy.port
            assert master.options.allow_hosts == [r"^(?:api\.anthropic\.com):443$"]
            assert master.options.confdir == str(cfg.data_dir / "ca")
        finally:
            master.shutdown()
    asyncio.run(main())


def test_no_script_entry_file_shipped():
    from pathlib import Path
    import airlock
    assert not (Path(airlock.__file__).parent / "mitm_entry.py").exists()


def test_page_prints_link_with_token(control, capsys):
    _, cenv = control
    assert cli.main(["page"], env=cenv) == 0
    out = capsys.readouterr().out.strip()
    token = load_config(None, env=cenv).token_path.read_text().strip()
    assert out.endswith(f"/#token={token}") and out.startswith("http://127.0.0.1:")


def test_cli_fails_cleanly_with_wrong_token(control, capsys):
    _, cenv = control
    load_config(None, env=cenv).token_path.write_text("not-the-server-token-0123456789")
    assert cli.main(["status"], env=cenv) == 1
    assert "token" in capsys.readouterr().err


def test_systemd_unit_reads_env_file_and_has_no_daily_restart(env, tmp_path):
    cli.main(["init", "--systemd"], env=env, runner=lambda argv: 0)
    unit = (tmp_path / "cfg" / "systemd" / "user" / "airlock.service").read_text()
    assert f"EnvironmentFile=-{tmp_path / 'cfg' / 'airlock' / 'env'}" in unit
    assert "RuntimeMaxSec" not in unit  # a daily restart would wipe decisions and block held requests


def test_init_only_locks_down_its_own_private_folder(env, tmp_path):
    import os
    notes = tmp_path / "notes"
    notes.mkdir()
    os.chmod(notes, 0o755)
    cli.main(["init"], env={**env, "AIRLOCK_ASK_RULES": str(notes / "ask.toml")})
    assert stat.S_IMODE(notes.stat().st_mode) == 0o755


# -- airlock add -------------------------------------------------------------

def _rules_file(env):
    return load_config(None, env=env).ask.rules


def test_add_creates_owner_only_rules_from_stdin(env, capsys, monkeypatch):
    import io
    from airlock.rules import load_rules
    monkeypatch.setattr("sys.stdin", io.StringIO("FAKE-ONE, FAKE-TWO,\nFAKE-THREE\n"))
    assert cli.main(["add"], env=env) == 0
    path = _rules_file(env)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    rules = load_rules(path, None, private=True).ask
    assert [(r.name, r.substring, r.on_timeout, r.case_insensitive) for r in rules] == [
        ("ask_1", "FAKE-ONE", "mask", True), ("ask_2", "FAKE-TWO", "mask", True), ("ask_3", "FAKE-THREE", "mask", True)]
    out = capsys.readouterr().out
    assert "added 3" in out and "FAKE-" not in out  # never echoes the values


def test_add_appends_skips_duplicates_and_keeps_other_rules(env, capsys, monkeypatch):
    import io
    from airlock.rules import load_rules
    cli.main(["init"], env=env)  # template has its own example rule
    monkeypatch.setattr("sys.stdin", io.StringIO("FAKE-ONE"))
    cli.main(["add"], env=env)
    monkeypatch.setattr("sys.stdin", io.StringIO("fake-one, FAKE-NEW"))
    capsys.readouterr()
    assert cli.main(["add", "--on-timeout", "block"], env=env) == 0
    rules = {r.name: r for r in load_rules(_rules_file(env), None, private=True).ask}
    assert "synthetic_review_example" in rules
    assert rules["ask_1"].substring == "FAKE-ONE" and rules["ask_2"].substring == "FAKE-NEW"
    assert rules["ask_2"].on_timeout == "block"
    out = capsys.readouterr().out
    assert "added 1" in out and "skipped 1" in out


def test_add_case_sensitive_and_awkward_characters_round_trip(env, monkeypatch):
    import io
    from airlock.rules import load_rules
    value = 'Fake "Quoted" \\path\\ ünïcode\ttab'
    monkeypatch.setattr("sys.stdin", io.StringIO(value))
    assert cli.main(["add", "--case-sensitive"], env=env) == 0
    (rule,) = load_rules(_rules_file(env), None, private=True).ask
    assert rule.substring == value and rule.case_insensitive is False


def test_add_reads_hidden_prompt_on_a_terminal(env, monkeypatch):
    from airlock.rules import load_rules

    class Tty:
        def isatty(self):
            return True

    monkeypatch.setattr("sys.stdin", Tty())
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "FAKE-A, FAKE-B")
    assert cli.main(["add"], env=env) == 0
    assert len(load_rules(_rules_file(env), None, private=True).ask) == 2


def test_add_with_nothing_to_add(env, capsys, monkeypatch):
    import io
    monkeypatch.setattr("sys.stdin", io.StringIO(" , ,\n"))
    assert cli.main(["add"], env=env) == 2
    assert "no values" in capsys.readouterr().err


def test_add_refuses_rules_file_others_can_read(env, capsys, monkeypatch):
    import io
    cli.main(["init"], env=env)
    _rules_file(env).chmod(0o644)
    monkeypatch.setattr("sys.stdin", io.StringIO("FAKE-ONE"))
    assert cli.main(["add"], env=env) == 2
    assert "readable by other users" in capsys.readouterr().err


def test_add_restart_runs_systemctl(env, monkeypatch):
    import io
    calls = []
    monkeypatch.setattr("sys.stdin", io.StringIO("FAKE-ONE"))
    assert cli.main(["add", "--restart"], env=env, runner=lambda argv: calls.append(argv) or 0) == 0
    assert ["systemctl", "--user", "restart", "airlock"] in calls
