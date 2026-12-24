"""Client for LocalAI's PII detection endpoint (POST /api/pii/analyze)."""
from __future__ import annotations

import hashlib
import json
import math
import threading
import urllib.error
import urllib.request
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import urlparse

from airlock.json_spans import UnsafeRequest

MAX_RESPONSE_BYTES = 1024 * 1024
MAX_TEXT_BYTES = 2 * 1024 * 1024
CHUNK_BYTES = 8192
CHUNK_OVERLAP_BYTES = 1024
CACHE_ENTRIES = 4096


@dataclass(frozen=True)
class Detection:
    """One LocalAI detection; start/end are code-point offsets into the scanned string."""

    entity_type: str
    source: str
    start: int
    end: int
    score: float
    action: str


class LocalAIClient:
    def __init__(
        self,
        url: str,
        api_key: str | None,
        detectors: list[str] | tuple[str, ...],
        timeout: float,
        opener: Callable[..., Any] | None = None,
    ):
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("LocalAI URL must be http(s)")
        self.endpoint = url.rstrip("/") + "/api/pii/analyze"
        self.api_key = api_key
        self.detectors = list(detectors)
        self.timeout = timeout
        # Ambient proxy variables must not redirect request text elsewhere.
        self._opener = opener or urllib.request.build_opener(urllib.request.ProxyHandler({})).open
        self._cache: OrderedDict[str, tuple[Detection, ...]] = OrderedDict()
        self._lock = threading.Lock()

    def analyze_many(self, texts: list[str]) -> list[list[Detection]]:
        return [list(self._analyze_cached(text)) for text in texts]

    def _analyze_cached(self, text: str) -> tuple[Detection, ...]:
        if not text:
            return ()
        key = hashlib.sha256(text.encode("utf-8")).hexdigest()
        with self._lock:
            cached = self._cache.get(key)
            if cached is not None:
                self._cache.move_to_end(key)
                return cached
        result = tuple(self._analyze(text))  # outside the lock: requests run in parallel
        with self._lock:
            self._cache[key] = result
            while len(self._cache) > CACHE_ENTRIES:
                self._cache.popitem(last=False)
        return result

    def _analyze(self, text: str) -> list[Detection]:
        encoded = text.encode("utf-8")
        if len(encoded) > MAX_TEXT_BYTES:
            raise UnsafeRequest("text exceeds LocalAI input limit")
        found: dict[tuple[int, int, str, str], tuple[float, str]] = {}
        for start, end in self._chunk_ranges(encoded):
            chunk = encoded[start:end]
            try:
                chunk_text = chunk.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise UnsafeRequest("LocalAI chunk is not UTF-8 aligned") from exc
            for entity in self._request(chunk_text):
                parsed = self._entity(entity, len(chunk))
                if parsed is None:
                    continue
                kind, source, local_start, local_end, score, action = parsed
                if start > 0 and local_start == 0:
                    continue  # truncated at the leading overlap edge
                if end < len(encoded) and local_end == len(chunk):
                    continue  # truncated at the trailing edge; the next chunk has it whole
                found[(start + local_start, start + local_end, kind, source)] = (score, action)
        detections: list[Detection] = []
        for (byte_start, byte_end, kind, source), (score, action) in sorted(found.items()):
            if not (_boundary(encoded, byte_start) and _boundary(encoded, byte_end)):
                raise UnsafeRequest("LocalAI span is not UTF-8 aligned")
            char_start = len(encoded[:byte_start].decode("utf-8"))
            char_end = char_start + len(encoded[byte_start:byte_end].decode("utf-8"))
            detections.append(Detection(kind, source, char_start, char_end, score, action))
        return detections

    @staticmethod
    def _entity(entity: Any, limit: int) -> tuple[str, str, int, int, float, str] | None:
        if not isinstance(entity, dict) or not isinstance(entity.get("entity_type"), str):
            raise UnsafeRequest("invalid LocalAI entity")
        try:
            start, end = int(entity["start"]), int(entity["end"])
            score = float(entity.get("score", 1.0))
        except (KeyError, TypeError, ValueError) as exc:
            raise UnsafeRequest("invalid LocalAI span") from exc
        action = entity.get("action", "mask")
        if action not in {"mask", "block", "allow"} or not math.isfinite(score):
            raise UnsafeRequest("invalid LocalAI action")
        if start < 0 or end <= start or end > limit:
            raise UnsafeRequest("LocalAI span out of bounds")
        return entity["entity_type"], str(entity.get("source", "ner")), start, end, score, action

    def _request(self, text: str) -> list[Any]:
        payload: dict[str, Any] = {"text": text}
        if self.detectors:
            payload["detectors"] = self.detectors
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        request = urllib.request.Request(self.endpoint, data=json.dumps(payload).encode("utf-8"), headers=headers)
        size = len(text.encode("utf-8"))
        try:
            with self._opener(request, timeout=self.timeout) as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            raise UnsafeRequest(f"LocalAI request failed (HTTP {exc.code}; input_bytes={size})") from exc
        except Exception as exc:
            raise UnsafeRequest(f"LocalAI request failed ({type(exc).__name__}; input_bytes={size})") from exc
        if len(raw) > MAX_RESPONSE_BYTES:
            raise UnsafeRequest("LocalAI response too large")
        try:
            result = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise UnsafeRequest("invalid LocalAI response") from exc
        entities = result.get("entities", []) if isinstance(result, dict) else None
        if not isinstance(entities, list):
            raise UnsafeRequest("invalid LocalAI entities")
        return entities

    @staticmethod
    def _chunk_ranges(data: bytes) -> list[tuple[int, int]]:
        ranges: list[tuple[int, int]] = []
        start = 0
        while start < len(data):
            end = min(start + CHUNK_BYTES, len(data))
            if end < len(data):
                while end > start and (data[end] & 0xC0) == 0x80:
                    end -= 1
                if end <= start:
                    raise UnsafeRequest("could not align LocalAI chunk")
            ranges.append((start, end))
            if end == len(data):
                break
            next_start = max(0, end - CHUNK_OVERLAP_BYTES)
            while 0 < next_start < len(data) and (data[next_start] & 0xC0) == 0x80:
                next_start += 1
            if next_start <= start:
                raise UnsafeRequest("LocalAI chunks do not make progress")
            start = next_start
        return ranges


def _boundary(data: bytes, index: int) -> bool:
    return index == 0 or index == len(data) or (data[index] & 0xC0) != 0x80
