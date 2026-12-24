import json

from airlock.responses import ToolIndex, tool_uses


def sse(*events):
    return "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode()


STREAM = sse(
    {"type": "message_start", "message": {"id": "m", "content": []}},
    {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
    {"type": "content_block_stop", "index": 0},
    {"type": "content_block_start", "index": 1, "content_block": {"type": "tool_use", "id": "t1", "name": "Read", "input": {}}},
    {"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": "{\"file_pa"}},
    {"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": "th\":\"notes.txt\"}"}},
    {"type": "content_block_stop", "index": 1},
    {"type": "message_stop"},
)


def test_tool_uses_from_stream():
    assert tool_uses(STREAM, "text/event-stream; charset=utf-8") == {"t1": ("Read", '{"file_path":"notes.txt"}')}


def test_tool_uses_from_json():
    body = json.dumps({"content": [{"type": "tool_use", "id": "t2", "name": "Bash", "input": {"command": "ls"}}]}).encode()
    assert tool_uses(body, "application/json") == {"t2": ("Bash", '{"command":"ls"}')}


def test_tool_uses_tolerates_garbage():
    assert tool_uses(b"data: {not json\n\n", "text/event-stream") == {}
    assert tool_uses(b"\xff\xfe", "application/json") == {}


def test_tool_index_is_bounded():
    index = ToolIndex(limit=2)
    index.add({"a": ("A", "{}"), "b": ("B", "{}")})
    index.add({"c": ("C", "{}")})
    assert set(index.snapshot()) == {"b", "c"}
