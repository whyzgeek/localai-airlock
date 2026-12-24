from airlock.detect import Detection
from airlock.json_spans import target_string_paths
from airlock.rules import AskRule, Rules
from airlock.scan import scan

SALT = b"0" * 16
ALPHA = AskRule("alpha", "mask", substring="FAKE-ALPHA-SECRET-1234")
BETA = AskRule("beta", "block", substring="FAKE-BETA")
RULES = Rules((), (ALPHA, BETA))


def values_of(root):
    out = []
    for path in sorted(target_string_paths(root), key=str):
        node = root
        for part in path:
            node = node[part]
        out.append((path, node))
    return out


def run(root, rules=RULES, detections=None):
    return scan(root, values_of(root), rules, detections or {}, SALT)


def test_all_hits_returned():
    root = {"messages": [
        {"role": "user", "content": "FAKE-ALPHA-SECRET-1234 and FAKE-BETA"},
        {"role": "assistant", "content": "again FAKE-ALPHA-SECRET-1234"},
    ]}
    hits = run(root)
    assert sorted(h.rule for h in hits) == ["alpha", "alpha", "beta"]
    assert all(h.value in {"FAKE-ALPHA-SECRET-1234", "FAKE-BETA"} for h in hits)


def test_tool_result_resolves_tool():
    root = {"messages": [
        {"role": "assistant", "content": [
            {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "cat notes.txt"}}]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "t1", "content": "line FAKE-BETA line"}]},
    ]}
    (hit,) = run(root)
    assert hit.source.kind == "tool_result"
    assert hit.source.tool == "Bash"
    assert "cat notes.txt" in hit.source.tool_input
    assert hit.source.message_index == 1


def test_kinds():
    root = {
        "system": [{"type": "text", "text": "sys FAKE-BETA"}],
        "messages": [
            {"role": "user", "content": [{"type": "text", "text": "u FAKE-BETA"}]},
            {"role": "assistant", "content": [
                {"type": "text", "text": "a FAKE-BETA"},
                {"type": "tool_use", "id": "t9", "name": "Write", "input": {"content": "FAKE-BETA"}},
            ]},
        ],
    }
    kinds = sorted(h.source.kind for h in run(root))
    assert kinds == ["assistant", "system", "tool_input", "user"]
    tool_hit = next(h for h in run(root) if h.source.kind == "tool_input")
    assert tool_hit.source.tool == "Write"


def test_case_variants_share_one_key():
    root = {"messages": [{"role": "user", "content": "FAKE-ALPHA-SECRET-1234 fake-alpha-secret-1234"}]}
    a, b = run(root)
    assert a.key == b.key
    assert {a.value, b.value} == {"FAKE-ALPHA-SECRET-1234", "fake-alpha-secret-1234"}


def test_keys_differ_by_rule_value_and_salt():
    root = {"messages": [{"role": "user", "content": "FAKE-ALPHA-SECRET-1234 FAKE-BETA"}]}
    a, b = run(root)
    assert a.key != b.key
    (other,) = scan(root, values_of(root), Rules((), (BETA,)), {}, b"1" * 16)
    assert other.key != b.key


def test_context_window():
    text = "x" * 100 + "FAKE-BETA" + "y" * 100
    (hit,) = run({"messages": [{"role": "user", "content": text}]})
    assert hit.source.before == "x" * 80
    assert hit.source.after == "y" * 80


def test_skips_thinking_and_binary():
    root = {"messages": [
        {"role": "assistant", "content": [
            {"type": "thinking", "thinking": "FAKE-BETA", "signature": "sig"},
            {"type": "redacted_thinking", "data": "FAKE-BETA"},
        ]},
        {"role": "user", "content": [
            {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "FAKE-BETA"}},
            {"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": "FAKE-BETA"}},
        ]},
    ]}
    assert run(root) == []


def test_entity_rule_uses_detections():
    rule = AskRule("people", "mask", entity="PERSON")
    root = {"messages": [{"role": "user", "content": "hello Alice Example, bye"}]}
    path = ("messages", 0, "content")
    det = Detection(entity_type="person", source="ner", start=6, end=19, score=0.99, action="mask")
    (hit,) = run(root, Rules((), (rule,)), {path: [det]})
    assert hit.rule == "people"
    assert hit.value == "Alice Example"
    assert (hit.start, hit.end) == (6, 19)
    assert hit.on_timeout == "mask"


def test_tool_result_resolves_from_known_tools():
    # Server-side threads: the request carries only the tool_result; the tool_use came in an earlier response.
    root = {"thread": {"id": "th"}, "messages": [
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t9", "content": "x FAKE-BETA y"}]}]}
    hits = scan(root, values_of(root), RULES, {}, SALT, tools={"t9": ("Read", '{"file_path":"notes.txt"}')})
    (hit,) = hits
    assert hit.source.tool == "Read"
    assert hit.source.tool_input == '{"file_path":"notes.txt"}'
