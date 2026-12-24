import json
import urllib.error

import pytest

from airlock.detect import CHUNK_BYTES, Detection, LocalAIClient
from airlock.json_spans import UnsafeRequest


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, size=-1):
        return self.payload if size < 0 else self.payload[:size]


def entity(text, needle, entity_type="email", action="mask", score=0.99, source="ner"):
    start = len(text[: text.index(needle)].encode("utf-8"))
    return {"entity_type": entity_type, "source": source, "start": start,
            "end": start + len(needle.encode("utf-8")), "score": score, "action": action}


def email_opener(calls=None):
    def opener(request, timeout):
        payload = json.loads(request.data)
        if calls is not None:
            calls.append((request, payload))
        text = payload["text"]
        found = [entity(text, "alice@example.com")] if "alice@example.com" in text else []
        return FakeResponse(json.dumps({"entities": found, "blocked": False}).encode())
    return opener


def client(opener, **kw):
    return LocalAIClient(url="http://127.0.0.1:8080", api_key=kw.get("api_key"),
                         detectors=kw.get("detectors", ["d1"]), timeout=5, opener=opener)


def test_byte_offsets_converted_to_code_points():
    text = "😀é alice@example.com"
    (dets,) = client(email_opener()).analyze_many([text])
    (det,) = dets
    assert isinstance(det, Detection)
    assert text[det.start:det.end] == "alice@example.com"
    assert det.entity_type == "email" and det.source == "ner" and det.action == "mask"


def test_analyze_many_cache_hits():
    calls = []
    c = client(email_opener(calls))
    c.analyze_many(["same alice@example.com"])
    c.analyze_many(["same alice@example.com"])
    assert len(calls) == 1


def test_endpoint_detectors_and_api_key_header_sent():
    calls = []
    client(email_opener(calls), api_key="test-key", detectors=["a", "b"]).analyze_many(["x"])
    request, payload = calls[0]
    assert request.full_url == "http://127.0.0.1:8080/api/pii/analyze"
    assert request.get_header("Authorization") == "Bearer test-key"
    assert payload["detectors"] == ["a", "b"]


def test_no_detectors_omits_field():
    calls = []
    client(email_opener(calls), detectors=[]).analyze_many(["x"])
    assert "detectors" not in calls[0][1]


def test_localai_unreachable_fails_closed():
    def opener(request, timeout):
        raise urllib.error.URLError("refused")
    with pytest.raises(UnsafeRequest, match="LocalAI request failed"):
        client(opener).analyze_many(["text"])


def test_large_unicode_input_finds_boundary_entity_once():
    text = "😀" * 3000 + "a" * (CHUNK_BYTES - 5) + "alice@example.com" + "b" * 100
    (dets,) = client(email_opener()).analyze_many([text])
    assert len(dets) == 1
    assert text[dets[0].start:dets[0].end] == "alice@example.com"


def test_out_of_bounds_span_fails_closed():
    def opener(request, timeout):
        bad = {"entity_type": "email", "source": "ner", "start": 0, "end": 999, "score": 1, "action": "mask"}
        return FakeResponse(json.dumps({"entities": [bad], "blocked": False}).encode())
    with pytest.raises(UnsafeRequest):
        client(opener).analyze_many(["short"])


def test_mid_character_span_fails_closed():
    def opener(request, timeout):
        bad = {"entity_type": "email", "source": "ner", "start": 1, "end": 3, "score": 1, "action": "mask"}
        return FakeResponse(json.dumps({"entities": [bad], "blocked": False}).encode())
    with pytest.raises(UnsafeRequest):
        client(opener).analyze_many(["éé"])


def test_ambient_proxy_env_ignored(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.example.com:1")
    c = LocalAIClient(url="http://127.0.0.1:8080", api_key=None, detectors=[], timeout=5)
    proxies = [h.proxies for h in c._opener.__self__.handlers if hasattr(h, "proxies")]
    assert all(p == {} for p in proxies)


def test_non_http_url_rejected():
    with pytest.raises(ValueError):
        LocalAIClient(url="file:///etc/passwd", api_key=None, detectors=[], timeout=5)


def test_cache_is_thread_safe(monkeypatch):
    import threading
    import airlock.detect as detect
    monkeypatch.setattr(detect, "CACHE_ENTRIES", 2)

    def opener(request, timeout):
        import time
        time.sleep(0.0005)
        return FakeResponse(b'{"entities": [], "blocked": false}')

    c = client(opener)
    errors = []

    def worker(n):
        try:
            for i in range(300):
                c.analyze_many([f"text {(n * 7 + i) % 5}"])
        except Exception as exc:  # noqa: BLE001
            errors.append(repr(exc))

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    assert errors == []
    assert len(c._cache) <= 2
