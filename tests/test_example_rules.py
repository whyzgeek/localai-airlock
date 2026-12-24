"""The shipped example auto rules: real-shaped fakes match, everyday text does not.

Fake tokens are assembled at runtime so no key-shaped literal sits in the repo.
"""
from pathlib import Path

import pytest

from airlock.rules import load_rules

RULES = load_rules(None, Path(__file__).resolve().parent.parent / "src" / "airlock" / "templates" / "auto-rules.toml").auto


def matched(text):
    return sorted({r.name for r in RULES if r.regex.search(text)})


A36 = "A1b2C3d4" * 4 + "E5f6"

POSITIVE = {
    "anthropic_key": "key " + "sk-" + "ant-api03-" + A36 + " end",
    "anthropic_key ": "oauth " + "sk-" + "ant-oat01-" + A36,
    "openai_api_key": "OPENAI=" + "sk-" + "proj-" + A36 + A36,
    "openai_api_key ": "legacy " + "sk-" + A36 + "Zz9Yy8Xx7W",
    "github_token": "gh" + "p_" + A36,
    "github_pat": "github" + "_pat_" + A36,
    "gitlab_token": "gl" + "pat-" + "x1Y2z3W4v5U6t7S8r9Q0",
    "huggingface_token": "token=" + "hf" + "_" + A36,
    "npm_token": "//registry.npmjs.org/:_authToken=" + "npm" + "_" + A36,
    "aws_access_key": "aws " + "AK" + "IA" + "ABCDEFGH12345678" + " x",
    "aws_access_key ": "AS" + "IA" + "ABCDEFGH12345678",
    "google_api_key": "AI" + "za" + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q",
    "slack_token": "xo" + "xb-" + "1234567890-abcdefghij",
    "slack_webhook": "https://hooks.slack.com/services/" + "T000/B000/" + A36,
    "stripe_key": "sk" + "_live_" + A36,
    "jwt": "ey" + "JhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlLWZha2U",
    "private_key_block": "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIfake\n-----END RSA PRIVATE KEY-----",
    "private_key_block ": "head\n-----BEGIN " + "OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAA (cut off",
    "url_credentials": "postgres://admin:" + "hunter2fake" + "@example.com/app",
    "bearer_token": "Authorization: Bearer " + A36,
    "private_ipv4_10": "host 10.1.2.3 up",
    "private_ipv4_172_16": "gw 172.20.0.1",
    "private_ipv4_192_168": "router 192.168.1.254:80",
    "private_ipv4_link_local": "metadata 169.254.169.254",
    "private_ipv6_ula": "addr fd12:3456:789a::1",
    "private_ipv6_link_local": "addr fe80::1",
}

NEGATIVE = [
    "pip install sk-learn-tutorial-for-beginners-2024",
    "the risk-management-framework-controller service",
    "curl http://127.0.0.1:8446/api/v1/health and localhost ::1",
    "version 10.1.2.3.4 of the package",
    "Public DNS 8.8.8.8 and 1.1.1.1",
    "ssh://git@github.com/example/repo.git",  # privacy-check: allow
    "hf_token_from_environment_variable_name",
    "Authorization: Bearer ${process.env.TOKEN}",
    "AKIA is the prefix of AWS keys",
]


@pytest.mark.parametrize("name", sorted(POSITIVE))
def test_positive(name):
    assert name.strip() in matched(POSITIVE[name])


@pytest.mark.parametrize("text", NEGATIVE)
def test_negative(text):
    assert matched(text) == []


def test_every_rule_has_a_positive_case():
    assert {r.name for r in RULES} == {n.strip() for n in POSITIVE}


def test_secrets_mask_rather_than_block():
    # A block fails the whole turn; masking keeps the value local and the session working.
    assert {r.action for r in RULES} == {"mask"}
