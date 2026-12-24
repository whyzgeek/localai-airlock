import json
import re
from pathlib import Path

import pytest

from airlock.detect import Detection
from airlock.json_spans import UnsafeRequest
from airlock.pipeline import analyze, apply, session_identity
from airlock.rules import AskRule, AutoRule, Rules, load_rules

FIX = Path(__file__).resolve().parent / "fixtures"
SALT = b"s" * 16
FAKE_MASK = Rules([AutoRule("fake", re.compile(r"FAKE-[A-Z0-9]+"), "mask")])
ALPHA = AskRule("alpha", "mask", substring="ALPHA-ONE")
BETA = AskRule("beta", "mask", substring="BETA-TWO")
ASK = Rules((), (ALPHA, BETA))


def body_of(content):
    return json.dumps({"messages": [{"role": "user", "content": content}]}).encode()


class FakeClient:
    def __init__(self, by_text=None, fail=False):
        self.by_text = by_text or {}
        self.fail = fail
        self.calls = 0

    def analyze_many(self, texts):
        self.calls += 1
        if self.fail:
            raise UnsafeRequest("LocalAI request failed")
        return [list(self.by_text.get(t, [])) for t in texts]


def test_clean_request_is_byte_identical():
    body = (b'{ "model": "m", "messages": [{"role":"user","content":"hello"}], '
            b'"system": [{"type":"text","text":"system text"}], '
            b'"tools": [{"name":"custom","input_schema":{"type":"object"}}], "unknown": {"number":1.00} }')
    rules = load_rules(ask_path=None, auto_path=FIX / "auto-rules.toml")
    analysis = analyze(rules, body, None, SALT)
    assert apply(rules, analysis, {}) == (body, "unchanged")


def test_untouched_bytes_identical():
    body = (b'{"messages":[\n  {"role":"assistant","content":[{"type":"thinking","thinking":"FAKE-AAA1 \\u00e9",'
            b'"signature":"c2ln+/=="},{"type":"text","text":"keep \\u00e9 FAKE-BBB2"}]},\n'
            b'  {"role":"user","content":"x"}], "temperature": 1.0e5 ,"stream":true}')
    analysis = analyze(FAKE_MASK, body, None, SALT)
    out, status = apply(FAKE_MASK, analysis, {})
    assert status == "masked"
    original_span = b'"keep \\u00e9 FAKE-BBB2"'
    start = body.index(original_span)
    prefix, suffix = body[:start], body[start + len(original_span):]
    assert out.startswith(prefix) and out.endswith(suffix)
    assert json.loads(out)["messages"][0]["content"][1]["text"] == "keep é [REDACTED:pattern:fake]"
    assert b'"thinking":"FAKE-AAA1 \\u00e9"' in out


def test_masking_preserves_tools_and_unknown_fields():
    body = (b'{ "messages": [{"role":"user","content":[{"type":"text","text":"hello FAKE-ABC123"}]}], '
            b'"tools": [{"name":"custom","input_schema":{"type":"object"}}], "unknown": {"number":1.00} }')
    out, status = apply(FAKE_MASK, analyze(FAKE_MASK, body, None, SALT), {})
    assert status == "masked" and b"FAKE-ABC123" not in out
    assert b'"unknown": {"number":1.00}' in out


def test_escaped_json_string_is_edited_safely():
    body = b'{"messages":[{"role":"user","content":"quote: \\" FAKE-ABC123 \\\\ end"}]}'
    out, _ = apply(FAKE_MASK, analyze(FAKE_MASK, body, None, SALT), {})
    assert json.loads(out)["messages"][0]["content"] == 'quote: " [REDACTED:pattern:fake] \\ end'


def test_duplicate_keys_fail_closed():
    with pytest.raises(UnsafeRequest):
        analyze(FAKE_MASK, b'{"messages":[{"role":"user","content":"a","content":"b"}]}', None, SALT)


def test_analyze_auto_block_short_circuits_localai():
    rules = load_rules(ask_path=None, auto_path=FIX / "auto-rules.toml")
    client = FakeClient()
    analysis = analyze(rules, body_of("fake sk-ant-api03-FAKE1234FAKE1234"), client, SALT)
    assert analysis.blocked and analysis.hits == [] and client.calls == 0


def test_apply_masks_only_masked_keys():
    body = body_of("a ALPHA-ONE b BETA-TWO c")
    analysis = analyze(ASK, body, None, SALT)
    keys = {h.rule: h.key for h in analysis.hits}
    out, status = apply(ASK, analysis, {keys["alpha"]: "mask", keys["beta"]: "allow"})
    assert status == "masked"
    assert json.loads(out)["messages"][0]["content"] == "a [REDACTED:ask:alpha] b BETA-TWO c"


def test_apply_block_wins():
    analysis = analyze(ASK, body_of("ALPHA-ONE BETA-TWO"), None, SALT)
    keys = {h.rule: h.key for h in analysis.hits}
    out, status = apply(ASK, analysis, {keys["alpha"]: "mask", keys["beta"]: "block"})
    assert status == "blocked"


def test_localai_block_short_circuits():
    text = "token here"
    det = Detection("PASSWORD", "pattern", 0, 5, 1.0, "block")
    analysis = analyze(Rules(), body_of(text), FakeClient({text: [det]}), SALT)
    assert analysis.blocked


def test_localai_mask_token_format_and_allow_ignored():
    text = "mail alice@example.com and Alice Example"
    dets = [Detection("email", "ner", 5, 22, 0.99, "mask"), Detection("PERSON", "ner", 27, 40, 0.99, "allow")]
    analysis = analyze(Rules(), body_of(text), FakeClient({text: dets}), SALT)
    out, status = apply(Rules(), analysis, {})
    assert json.loads(out)["messages"][0]["content"] == "mail [REDACTED:ner:EMAIL] and Alice Example"


def test_entity_ask_overrides_localai_action():
    rules = Rules((), (AskRule("people", "mask", entity="PERSON"),))
    text = "hi Alice Example"
    dets = [Detection("PERSON", "ner", 3, 16, 0.99, "block")]
    analysis = analyze(rules, body_of(text), FakeClient({text: dets}), SALT)
    assert not analysis.blocked
    (hit,) = analysis.hits
    out, status = apply(rules, analysis, {hit.key: "allow"})
    assert status == "unchanged"


def test_localai_failure_fails_closed_when_required():
    with pytest.raises(UnsafeRequest):
        analyze(Rules(), body_of("x"), FakeClient(fail=True), SALT, required=True)


def test_localai_failure_tolerated_when_optional():
    analysis = analyze(FAKE_MASK, body_of("FAKE-ZZZ9"), FakeClient(fail=True), SALT, required=False)
    out, status = apply(FAKE_MASK, analysis, {})
    assert status == "masked"


def test_thinking_and_images_not_sent_to_localai():
    body = json.dumps({"messages": [{"role": "assistant", "content": [
        {"type": "thinking", "thinking": "secret thought", "signature": "sig"},
        {"type": "text", "text": "visible"}]}, {"role": "user", "content": [
        {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "QUJD"}}]}]}).encode()

    class Recorder(FakeClient):
        def analyze_many(self, texts):
            self.seen = texts
            return [[] for _ in texts]

    rec = Recorder()
    analyze(Rules(), body, rec, SALT)
    assert rec.seen == ["visible"]


def test_session_identity_order():
    root = {"metadata": {"user_id": json.dumps({"session_id": "from-meta"})}}
    assert session_identity({"x-claude-code-session-id": "native", "x-airlock-session": "tag",
                             "x-claude-code-request-class": "main"}, root) == ("native", "main")
    assert session_identity({"x-airlock-session": "tag"}, root) == ("tag", "unknown")
    assert session_identity({}, root) == ("from-meta", "unknown")
    assert session_identity({}, {}) == ("unknown", "unknown")


def test_structural_fields_never_scanned_but_tool_input_is():
    body = json.dumps({"messages": [{"role": "assistant", "content": [
        {"type": "tool_use", "id": "toolu_1", "name": "Bash", "input": {"id": "FAKE-IN1", "type": "x"}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_1", "content": "out",
                                      "cache_control": {"type": "ephemeral"}}]}]}).encode()
    analysis = analyze(Rules(), body, None, SALT)
    assert sorted(v for _, _, v, _ in analysis.items) == ["FAKE-IN1", "out", "x"]


BILLING = "x-anthropic-billing-header: cc_version=1.2.3.abc; cc_entrypoint=cli; cch=8f3a1;"


def test_billing_header_line_never_edited():
    body = json.dumps({"system": [{"type": "text", "text": BILLING}, {"type": "text", "text": "FAKE-X1 here"}],
                       "messages": [{"role": "user", "content": "hi"}]}).encode()
    det = Detection("http_cookie", "ner", 28, len(BILLING), 0.94, "mask")
    client = FakeClient({BILLING: [det]})
    seen = []
    orig = client.analyze_many
    client.analyze_many = lambda texts: (seen.extend(texts), orig(texts))[1]
    rules = Rules([AutoRule("fake", re.compile(r"FAKE-[A-Z0-9]+|cch=\w+"), "mask")])
    analysis = analyze(rules, body, client, SALT)
    out, status = apply(rules, analysis, {})
    root = json.loads(out)
    assert root["system"][0]["text"] == BILLING
    assert root["system"][1]["text"] == "[REDACTED:pattern:fake] here"
    assert BILLING not in seen


def test_localai_entities_filter():
    text = "mail alice@example.com and 2026-01-02"
    dets = [Detection("email", "ner", 5, 22, 0.99, "mask"), Detection("date", "ner", 27, 37, 1.0, "mask")]
    analysis = analyze(Rules(), body_of(text), FakeClient({text: dets}), SALT, entities=("EMAIL",))
    out, _ = apply(Rules(), analysis, {})
    assert json.loads(out)["messages"][0]["content"] == "mail [REDACTED:ner:EMAIL] and 2026-01-02"


def test_localai_entities_filter_keeps_ask_entities():
    rules = Rules((), (AskRule("people", "mask", entity="PERSON"),))
    text = "hi Alice Example"
    analysis = analyze(rules, body_of(text), FakeClient({text: [Detection("PERSON", "ner", 3, 16, 0.99, "mask")]}),
                       SALT, entities=("email",))
    assert len(analysis.hits) == 1


def test_localai_min_score_filter():
    text = "call 555-0100 or 555-0199"
    dets = [Detection("phone_number", "ner", 5, 13, 0.90, "block"), Detection("phone_number", "ner", 17, 25, 0.97, "mask")]
    analysis = analyze(Rules(), body_of(text), FakeClient({text: dets}), SALT, min_score=0.95)
    assert not analysis.blocked
    out, _ = apply(Rules(), analysis, {})
    assert json.loads(out)["messages"][0]["content"] == "call 555-0100 or [REDACTED:ner:PHONE_NUMBER]"
