import http.client
import json

import pytest

from airlock.control import ControlServer
from airlock.ledger import Ledger
from airlock.scan import Hit, Source


def hit(key, value):
    return Hit(key, "alpha", value, "mask", Source("tool_result", "Bash", '{"command":"cat notes.txt"}', 1, "before ", " after"),
               ("messages", 1, "content"), 0, len(value))


TOKEN = "test-token-0123456789abcdef"


@pytest.fixture
def server():
    ledger = Ledger(timeout_seconds=300)
    ledger.observe("sess-1", "main", [hit("k1", "FAKE-ALPHA-SECRET-1234"), hit("k2", "FAKE-2")])
    srv = ControlServer(ledger, port=0, token=TOKEN)
    srv.start()
    yield srv, ledger
    srv.close()


def call(srv, method, path, body=None, headers=None, token=True):
    conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
    data = None if body is None else json.dumps(body).encode()
    hdrs = {"Content-Type": "application/json", **({"X-Airlock-Token": TOKEN} if token else {}), **(headers or {})}
    conn.request(method, path, body=data, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read()
    conn.close()
    ctype = resp.getheader("Content-Type", "")
    return resp.status, (json.loads(raw) if "json" in ctype else raw.decode())


GUARD = {"X-Airlock-Client": "1"}


def test_health(server):
    srv, _ = server
    assert call(srv, "GET", "/api/v1/health") == (200, {"ok": True, "version": 1, "name": "airlock"})


def test_sessions_list_shape(server):
    srv, _ = server
    status, data = call(srv, "GET", "/api/v1/sessions")
    assert status == 200
    (row,) = data["sessions"]
    assert row["session"] == "sess-1" and row["pending"] == 2 and row["held"] == 0
    assert set(row) >= {"session", "pending", "decided", "held", "agents", "next_deadline"}


def test_session_detail_has_full_value_and_source(server):
    srv, _ = server
    status, data = call(srv, "GET", "/api/v1/sessions/sess-1")
    assert status == 200
    finding = next(f for f in data["findings"] if f["key"] == "k1")
    assert finding["value"] == "FAKE-ALPHA-SECRET-1234"
    assert finding["sources"][0]["tool"] == "Bash"
    assert 0 < finding["seconds_left"] <= 300


def test_unknown_session_404(server):
    srv, _ = server
    assert call(srv, "GET", "/api/v1/sessions/nope")[0] == 404
    assert call(srv, "POST", "/api/v1/sessions/nope/decisions", {"all": "mask"}, GUARD)[0] == 404


def test_post_requires_guard_header(server):
    srv, ledger = server
    status, _ = call(srv, "POST", "/api/v1/sessions/sess-1/decisions", {"all": "mask"})
    assert status == 403
    assert ledger.snapshot()["sessions"][0]["pending"] == 2


def test_foreign_host_or_origin_rejected(server):
    srv, _ = server
    assert call(srv, "GET", "/api/v1/sessions", headers={"Host": "evil.example.com"})[0] == 403
    assert call(srv, "POST", "/api/v1/sessions/sess-1/decisions", {"all": "mask"},
                {**GUARD, "Origin": "http://evil.example.com"})[0] == 403


def test_decide_all_and_one(server):
    srv, ledger = server
    status, data = call(srv, "POST", "/api/v1/sessions/sess-1/decisions", {"decisions": {"k1": "allow"}}, GUARD)
    assert (status, data) == (200, {"applied": 1})
    status, data = call(srv, "POST", "/api/v1/sessions/sess-1/decisions", {"all": "mask"}, GUARD)
    assert (status, data) == (200, {"applied": 1})
    decisions = {f["key"]: f["decision"] for f in ledger.snapshot("sess-1")["findings"]}
    assert decisions == {"k1": "allow", "k2": "mask"}


def test_invalid_payload_400(server):
    srv, _ = server
    for payload in ({"all": "approve"}, {"decisions": "x"}, {}):
        assert call(srv, "POST", "/api/v1/sessions/sess-1/decisions", payload, GUARD)[0] == 400


def test_index_page_served_without_values(server):
    srv, _ = server
    status, page = call(srv, "GET", "/")
    assert status == 200
    assert "airlock" in page.lower()
    assert "FAKE-ALPHA" not in page  # values arrive only via the JSON API
    assert "innerHTML" not in page


def test_page_separates_pending_from_decided():
    from airlock.control import INDEX_HTML
    assert "Needs your decision" in INDEX_HTML
    assert "Decided this session" in INDEX_HTML
    assert "Nothing is waiting for your decision." in INDEX_HTML
    # open/closed state of the decided list survives the 1 s refresh
    assert "openDecided" in INDEX_HTML


def test_page_wording_matches_pane():
    from airlock.control import INDEX_HTML
    assert "requests waiting" not in INDEX_HTML  # held API calls confused the item count
    assert "For all ${waiting.length} items:" in INDEX_HTML
    assert "waiting.length > 1" in INDEX_HTML  # no decide-all row for a single item
    assert "If you don't decide:" in INDEX_HTML


def test_api_requires_token(server):
    srv, _ = server
    assert call(srv, "GET", "/api/v1/sessions", token=False)[0] == 401
    assert call(srv, "GET", "/api/v1/sessions/sess-1", token=False)[0] == 401
    assert call(srv, "GET", "/api/v1/sessions", token=False, headers={"X-Airlock-Token": "wrong"})[0] == 401
    assert call(srv, "POST", "/api/v1/sessions/sess-1/decisions", {"all": "allow"}, headers=GUARD, token=False)[0] == 401
    assert call(srv, "GET", "/api/v1/sessions")[0] == 200


def test_health_and_page_need_no_token(server):
    srv, _ = server
    assert call(srv, "GET", "/api/v1/health", token=False)[0] == 200
    status, page = call(srv, "GET", "/", token=False)
    assert status == 200 and "FAKE-ALPHA" not in page


def test_ensure_token_owner_only_and_stable(tmp_path):
    import stat
    from airlock.control import ensure_token
    path = tmp_path / "private" / "control-token"
    first = ensure_token(path)
    assert len(first) >= 32
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert ensure_token(path) == first


def test_ensure_token_replaces_file_others_can_read(tmp_path):
    import stat
    from airlock.control import ensure_token
    path = tmp_path / "control-token"
    path.write_text("leaked-token-value-0123456789abcdef")
    path.chmod(0o644)
    fresh = ensure_token(path)
    assert fresh != "leaked-token-value-0123456789abcdef"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_page_sends_token_from_fragment():
    from airlock.control import INDEX_HTML
    assert "location.hash" in INDEX_HTML and "X-Airlock-Token" in INDEX_HTML
    assert "airlock page" in INDEX_HTML  # tells the user how to get a link when the token is missing


def test_page_decide_all_sends_the_keys_it_showed():
    # {"all": d} would also decide items that arrived after the page last refreshed.
    from airlock.control import INDEX_HTML
    assert "{all:" not in INDEX_HTML.replace(" ", "")
    assert "Object.fromEntries(waiting.map(" in INDEX_HTML


def test_page_refreshes_never_overlap():
    from airlock.control import INDEX_HTML
    assert "if (loading) return" in INDEX_HTML
