from pathlib import Path

import pytest

from airlock.rules import AskRule, load_rules

FIX = Path(__file__).resolve().parent / "fixtures"
EXAMPLES = Path(__file__).resolve().parents[1] / "src" / "airlock" / "templates"


def write(tmp_path, text, name="ask.toml"):
    path = tmp_path / name
    path.write_text(text)
    return path


def test_ask_requires_on_timeout(tmp_path):
    path = write(tmp_path, '[[rule]]\nname = "a"\naction = "ask"\nsubstring = "x"\n')
    with pytest.raises(ValueError, match="invalid ask rule"):
        load_rules(ask_path=path, auto_path=None)


def test_ask_rejects_unknown_on_timeout(tmp_path):
    path = write(tmp_path, '[[rule]]\nname = "a"\naction = "ask"\nsubstring = "x"\non_timeout = "approve"\n')
    with pytest.raises(ValueError, match="invalid ask rule"):
        load_rules(ask_path=path, auto_path=None)


def test_ask_requires_exactly_one_of_substring_entity(tmp_path):
    both = write(tmp_path, '[[rule]]\nname = "a"\naction = "ask"\nsubstring = "x"\nentity = "PERSON"\non_timeout = "mask"\n')
    neither = write(tmp_path, '[[rule]]\nname = "a"\naction = "ask"\non_timeout = "mask"\n', "n.toml")
    for path in (both, neither):
        with pytest.raises(ValueError, match="invalid ask rule"):
            load_rules(ask_path=path, auto_path=None)


def test_entity_ask_rule_loads(tmp_path):
    path = write(tmp_path, '[[rule]]\nname = "people"\naction = "ask"\nentity = "PERSON"\non_timeout = "block"\n')
    rules = load_rules(ask_path=path, auto_path=None)
    assert rules.ask == (AskRule(name="people", on_timeout="block", entity="PERSON"),)
    assert rules.auto == ()


def test_sample_fixture_on_timeout():
    rules = load_rules(ask_path=FIX / "ask-rules.sample.toml", auto_path=None)
    assert {r.name: r.on_timeout for r in rules.ask} == {
        "sample_alpha": "mask", "sample_beta": "allow", "sample_gamma": "block"}


def test_example_files_load():
    rules = load_rules(ask_path=EXAMPLES / "ask-rules.toml", auto_path=EXAMPLES / "auto-rules.toml")
    assert len(rules.ask) == 2
    assert all(r.action in {"mask", "block"} for r in rules.auto)


def test_names_unique_across_files(tmp_path):
    ask = write(tmp_path, '[[rule]]\nname = "dup"\naction = "ask"\nsubstring = "x"\non_timeout = "mask"\n')
    auto = write(tmp_path, '[[rule]]\nname = "dup"\npattern = "y"\naction = "mask"\n', "auto.toml")
    with pytest.raises(ValueError, match="unique"):
        load_rules(ask_path=ask, auto_path=auto)


def test_ask_action_not_allowed_in_auto_file(tmp_path):
    auto = write(tmp_path, '[[rule]]\nname = "a"\naction = "ask"\nsubstring = "x"\non_timeout = "mask"\n')
    with pytest.raises(ValueError, match="invalid auto rule"):
        load_rules(ask_path=None, auto_path=auto)


def test_missing_files_give_empty_rules():
    rules = load_rules(ask_path=None, auto_path=None)
    assert rules.ask == () and rules.auto == ()


ASK_OK = '[[rule]]\nname = "a"\naction = "ask"\nsubstring = "FAKE-X"\non_timeout = "mask"\n'


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o604, 0o660])
def test_private_refuses_ask_file_others_can_read(tmp_path, mode):
    path = write(tmp_path, ASK_OK)
    path.chmod(mode)
    with pytest.raises(ValueError, match="readable by other users.*chmod 600"):
        load_rules(ask_path=path, auto_path=None, private=True)


def test_private_accepts_owner_only_ask_file(tmp_path):
    path = write(tmp_path, ASK_OK)
    path.chmod(0o600)
    assert len(load_rules(ask_path=path, auto_path=None, private=True).ask) == 1


def test_private_does_not_apply_to_auto_rules(tmp_path):
    auto = write(tmp_path, '[[rule]]\nname = "p"\npattern = "x"\naction = "mask"\n', "auto.toml")
    auto.chmod(0o644)
    assert len(load_rules(ask_path=None, auto_path=auto, private=True).auto) == 1


def test_proxy_loader_enforces_private(tmp_path):
    from airlock.addon import build_rules
    from airlock.config import load_config
    cfg = load_config(None, env={"HOME": str(tmp_path), "XDG_DATA_HOME": str(tmp_path / "data")})
    cfg.ask.rules.parent.mkdir(parents=True)
    cfg.ask.rules.write_text(ASK_OK)
    cfg.ask.rules.chmod(0o644)
    with pytest.raises(ValueError, match="readable by other users"):
        build_rules(cfg)
