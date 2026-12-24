import asyncio
import json

from mitmproxy.test import tflow, tutils

from airlock.addon import AirlockAddon
from airlock.config import load_config
from airlock.ledger import Ledger
from airlock.rules import AskRule, Rules


def make_flow(content, host="api.anthropic.com", path="/v1/messages", headers=None):
    req = tutils.treq(host=host, port=443, scheme=b"https", authority=host.encode(),
                      method=b"POST", path=path.encode(), content=content)
    for key, value in (headers or {}).items():
        req.headers[key] = value
    return tflow.tflow(req=req)


def make_addon(tmp_path):
    cfg = load_config(tmp_path / "none.toml", env={"HOME": str(tmp_path), "AIRLOCK_LOCALAI_REQUIRED": "false"})
    rules = Rules((), (AskRule("alpha", "mask", substring="FAKE-ALPHA-SECRET-1234"),))
    return AirlockAddon(config=cfg, rules=rules, client=None, ledger=Ledger(timeout_seconds=30))


def body(text):
    return json.dumps({"messages": [{"role": "user", "content": text}]}).encode()


def test_addon_strips_tag_headers(tmp_path):
    async def main():
        addon = make_addon(tmp_path)
        flow = make_flow(body("hello"), headers={"x-airlock-session": "s", "x-airlock-agent": "a"})
        await addon.request(flow)
        assert flow.response is None
        assert not [k for k in flow.request.headers if k.lower().startswith("x-airlock-")]
    asyncio.run(main())


def test_addon_ignores_other_hosts(tmp_path):
    async def main():
        addon = make_addon(tmp_path)
        flow = make_flow(b"not json", host="example.com")
        await addon.request(flow)
        assert flow.response is None and flow.request.content == b"not json"
    asyncio.run(main())


def test_addon_holds_then_releases(tmp_path):
    async def main():
        addon = make_addon(tmp_path)
        flow = make_flow(body("x FAKE-ALPHA-SECRET-1234 y"), headers={"x-claude-code-session-id": "s1"})
        task = asyncio.create_task(addon.request(flow))
        for _ in range(100):
            await asyncio.sleep(0.01)
            if addon.ledger.held("s1"):
                break
        assert addon.ledger.held("s1") == 1
        assert await asyncio.to_thread(addon.ledger.decide_all, "s1", "mask") == 1
        await asyncio.wait_for(task, 3)
        assert flow.response is None
        assert json.loads(flow.request.content)["messages"][0]["content"] == "x [REDACTED:ask:alpha] y"
    asyncio.run(main())


def test_addon_blocks_on_block_decision(tmp_path):
    async def main():
        addon = make_addon(tmp_path)
        flow = make_flow(body("FAKE-ALPHA-SECRET-1234"), headers={"x-claude-code-session-id": "s2"})
        task = asyncio.create_task(addon.request(flow))
        for _ in range(100):
            await asyncio.sleep(0.01)
            if addon.ledger.held("s2"):
                break
        addon.ledger.decide_all("s2", "block")
        await asyncio.wait_for(task, 3)
        assert flow.response.status_code == 400
        assert json.loads(flow.response.content)["error"]["type"] == "pii_blocked"
    asyncio.run(main())


def test_addon_invalid_json_fails_closed(tmp_path):
    async def main():
        addon = make_addon(tmp_path)
        flow = make_flow(b"{not json")
        await addon.request(flow)
        assert flow.response.status_code == 400
    asyncio.run(main())


def test_addon_inspects_count_tokens(tmp_path):
    async def main():
        addon = make_addon(tmp_path)
        flow = make_flow(body("FAKE-ALPHA-SECRET-1234"), path="/v1/messages/count_tokens",
                         headers={"x-claude-code-session-id": "s3"})
        addon.ledger.observe("s3", "main", [])
        task = asyncio.create_task(addon.request(flow))
        for _ in range(100):
            await asyncio.sleep(0.01)
            if addon.ledger.held("s3"):
                break
        assert addon.ledger.held("s3") == 1
        addon.ledger.decide_all("s3", "allow")
        await asyncio.wait_for(task, 3)
    asyncio.run(main())


def test_addon_runs_control_api_for_its_ledger(tmp_path):
    import http.client
    cfg = load_config(tmp_path / "none.toml", env={"HOME": str(tmp_path), "AIRLOCK_CONTROL_PORT": "0"})
    addon = AirlockAddon(config=cfg, rules=Rules(), client=None)
    addon.running()
    try:
        addon.ledger.observe("s9", "main", [])
        conn = http.client.HTTPConnection("127.0.0.1", addon.control.port, timeout=5)
        conn.request("GET", "/api/v1/sessions", headers={"X-Airlock-Token": addon.control.token})
        data = json.loads(conn.getresponse().read())
        assert [s["session"] for s in data["sessions"]] == ["s9"]
    finally:
        addon.done()


def test_addon_applies_localai_filters_from_config(tmp_path):
    from airlock.detect import Detection

    class Client:
        def analyze_many(self, texts):
            return [[Detection("date", "ner", 0, 10, 1.0, "block")] for _ in texts]

    async def main():
        cfg = load_config(tmp_path / "none.toml", env={"HOME": str(tmp_path), "AIRLOCK_LOCALAI_ENTITIES": "email"})
        addon = AirlockAddon(config=cfg, rules=Rules(), client=Client(), ledger=Ledger(timeout_seconds=30))
        flow = make_flow(body("2026-01-02 is fine"))
        await addon.request(flow)
        assert flow.response is None
    asyncio.run(main())


def test_addon_resolves_tool_from_earlier_response(tmp_path):
    from mitmproxy.test import tutils as tu

    async def main():
        addon = make_addon(tmp_path)
        first = make_flow(body("read it"), headers={"x-claude-code-session-id": "s7"})
        await addon.request(first)
        stream = (
            'data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"t5","name":"Read","input":{}}}\n\n'
            'data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\\"file_path\\":\\"notes.txt\\"}"}}\n\n'
            'data: {"type":"content_block_stop","index":0}\n\n'
        ).encode()
        first.response = tu.tresp(content=stream, headers=[(b"content-type", b"text/event-stream")])
        addon.response(first)
        second_body = json.dumps({"thread": {"id": "th"}, "messages": [{"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "t5", "content": "x FAKE-ALPHA-SECRET-1234 y"}]}]}).encode()
        flow = make_flow(second_body, headers={"x-claude-code-session-id": "s7"})
        task = asyncio.create_task(addon.request(flow))
        for _ in range(100):
            await asyncio.sleep(0.01)
            if addon.ledger.held("s7"):
                break
        (finding,) = addon.ledger.snapshot("s7")["findings"]
        assert finding["sources"][0]["tool"] == "Read"
        assert "notes.txt" in finding["sources"][0]["tool_input"]
        await asyncio.to_thread(addon.ledger.decide_all, "s7", "allow")
        await asyncio.wait_for(task, 3)
    asyncio.run(main())


def test_addon_fails_closed_on_any_error_in_the_hook(tmp_path):
    async def main():
        addon = make_addon(tmp_path)
        def boom(_request):
            raise RuntimeError("unexpected")
        addon._inspected = boom
        flow = make_flow(body("x FAKE-ALPHA-SECRET-1234 y"))
        await addon.request(flow)
        assert flow.response is not None and flow.response.status_code == 400
    asyncio.run(main())


def test_addon_logs_rule_counts_and_missing_ask_file(tmp_path, capsys):
    cfg = load_config(tmp_path / "none.toml", env={"HOME": str(tmp_path), "AIRLOCK_CONTROL_PORT": "0"})
    addon = AirlockAddon(config=cfg, client=None)
    addon.running()
    addon.done()
    err = capsys.readouterr().err
    assert "rules: 0 ask" in err
    assert "ask rules file not found" in err


def test_addon_shuts_down_if_control_port_is_taken(tmp_path, monkeypatch):
    import socket
    from mitmproxy import ctx
    taken = socket.socket()
    taken.bind(("127.0.0.1", 0))
    taken.listen()
    try:
        port = taken.getsockname()[1]
        cfg = load_config(tmp_path / "none.toml", env={"HOME": str(tmp_path), "AIRLOCK_CONTROL_PORT": str(port)})
        addon = AirlockAddon(config=cfg, rules=Rules(), client=None)
        calls = []
        monkeypatch.setattr(ctx, "master", type("M", (), {"shutdown": lambda self: calls.append(1)})(), raising=False)
        addon.running()
        assert calls == [1]
    finally:
        taken.close()
