from pathlib import Path

import pytest

from airlock.config import load_config


def test_defaults(tmp_path):
    cfg = load_config(tmp_path / "missing.toml", env={"HOME": "/home/alice"})
    assert cfg.proxy.port == 8444
    assert cfg.proxy.hosts == ("api.anthropic.com",)
    assert cfg.control.port == 8446
    assert cfg.ask.timeout == 300
    assert cfg.ask.rules == Path("/home/alice/.local/share/airlock/private/ask-rules.toml")
    assert cfg.auto.rules is None
    assert cfg.localai.url == "http://127.0.0.1:8080"
    assert cfg.localai.api_key_env == "LOCALAI_API_KEY"
    assert cfg.localai.detectors == ()
    assert cfg.localai.timeout == 60
    assert cfg.localai.required is True
    assert cfg.localai.entities == ()
    assert cfg.localai.min_score == 0.0


def test_toml_overrides_defaults(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text(
        '[proxy]\nport = 9100\nhosts = ["api.anthropic.com", "api.openai.com"]\n'
        '[localai]\nurl = "http://127.0.0.1:8123"\ndetectors = ["privacy-filter"]\n'
        '[ask]\ntimeout = 45\n'
    )
    cfg = load_config(path, env={"HOME": "/home/alice"})
    assert cfg.proxy.port == 9100
    assert cfg.proxy.hosts == ("api.anthropic.com", "api.openai.com")
    assert cfg.localai.url == "http://127.0.0.1:8123"
    assert cfg.localai.detectors == ("privacy-filter",)
    assert cfg.ask.timeout == 45


def test_env_overrides_toml(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text("[proxy]\nport = 9100\n")
    cfg = load_config(
        path,
        env={
            "HOME": "/home/alice",
            "AIRLOCK_PROXY_PORT": "9000",
            "AIRLOCK_LOCALAI_REQUIRED": "false",
            "AIRLOCK_LOCALAI_DETECTORS": "a,b",
        },
    )
    assert cfg.proxy.port == 9000
    assert cfg.localai.required is False
    assert cfg.localai.detectors == ("a", "b")


def test_paths_expand_user(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text('[auto]\nrules = "~/rules/auto.toml"\n')
    cfg = load_config(path, env={"HOME": "/home/alice"})
    assert cfg.auto.rules == Path("/home/alice/rules/auto.toml")


def test_xdg_config_home_respected(tmp_path):
    cfg = load_config(None, env={"HOME": "/home/alice", "XDG_CONFIG_HOME": str(tmp_path)})
    assert cfg.config_dir == tmp_path / "airlock"


def test_ask_rules_live_in_private_data_dir(tmp_path):
    cfg = load_config(None, env={"HOME": "/home/alice", "XDG_DATA_HOME": str(tmp_path)})
    assert cfg.ask.rules == tmp_path / "airlock" / "private" / "ask-rules.toml"


def test_unknown_key_rejected(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text("[proxy]\nprot = 1\n")
    with pytest.raises(ValueError, match="unknown config key: proxy.prot"):
        load_config(path, env={"HOME": "/home/alice"})


def test_invalid_env_value_rejected(tmp_path):
    with pytest.raises(ValueError, match="AIRLOCK_PROXY_PORT"):
        load_config(None, env={"HOME": "/home/alice", "AIRLOCK_PROXY_PORT": "abc"})


def test_localai_filters_from_env(tmp_path):
    cfg = load_config(tmp_path / "missing.toml", env={
        "HOME": "/home/alice", "AIRLOCK_LOCALAI_MIN_SCORE": "0.95", "AIRLOCK_LOCALAI_ENTITIES": "email,phone_number"})
    assert cfg.localai.min_score == 0.95
    assert cfg.localai.entities == ("email", "phone_number")


def test_auto_rules_default_to_config_dir_file_when_present(tmp_path):
    env = {"HOME": "/home/alice", "XDG_CONFIG_HOME": str(tmp_path)}
    assert load_config(None, env=env).auto.rules is None
    (tmp_path / "airlock").mkdir()
    (tmp_path / "airlock" / "auto-rules.toml").write_text("")
    assert load_config(None, env=env).auto.rules == tmp_path / "airlock" / "auto-rules.toml"
