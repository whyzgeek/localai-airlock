"""Loopback control API and browser page for deciding held findings.

JSON API (v1) used by the Claude Code mod, the CLI and the page:
  GET  /api/v1/health
  GET  /api/v1/sessions
  GET  /api/v1/sessions/{session}
  POST /api/v1/sessions/{session}/decisions   {"decisions": {key: d}} | {"all": d}
Every /api/v1 call except health needs ``X-Airlock-Token: <token>`` (the token lives in an
owner-only file, so other local users cannot read held values or decide); POSTs also need
``X-Airlock-Client: 1``; Host and Origin must be loopback.
"""
from __future__ import annotations

import hmac
import json
import os
import secrets
import threading
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import unquote, urlparse

from airlock.ledger import Ledger
from airlock.rules import DECISIONS

LOOPBACK = {"127.0.0.1", "localhost", "::1"}
MAX_BODY = 64 * 1024


def ensure_token(path: Path) -> str:
    """Return the control token, creating it (owner-only) if missing or readable by others."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    if path.exists() and not path.stat().st_mode & 0o077:
        token = path.read_text(encoding="utf-8").strip()
        if len(token) >= 32:
            return token
    token = secrets.token_urlsafe(32)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(token + "\n")
    os.replace(tmp, path)
    return token


class ControlServer:
    def __init__(self, ledger: Ledger, port: int = 8446, host: str = "127.0.0.1", *, token: str):
        if len(token) < 16:
            raise ValueError("control token too short")
        self.token = token
        self.ledger = ledger
        self.host = host
        self.port = port
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._server is not None:
            return
        server = ThreadingHTTPServer((self.host, self.port), _handler(self))
        server.daemon_threads = True
        self.port = server.server_address[1]
        self._server = server
        self._thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.2},
                                        name="airlock-control", daemon=True)
        self._thread.start()

    def close(self) -> None:
        server, self._server = self._server, None
        if server is not None:
            server.shutdown()
            server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None


def _handler(control: ControlServer):
    ledger = control.ledger

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            return  # never log paths (session ids) or clients

        def _loopback(self) -> bool:
            try:
                port = self.server.server_address[1]
                host = self.headers.get("Host")
                if host:
                    parsed = urlparse("//" + host)
                    if parsed.hostname not in LOOPBACK or (parsed.port or 80) != port:
                        return False
                origin = self.headers.get("Origin")
                if origin:
                    parsed = urlparse(origin)
                    if parsed.scheme != "http" or parsed.hostname not in LOOPBACK or (parsed.port or 80) != port:
                        return False
            except ValueError:
                return False
            return True

        def _send(self, status: int, payload: Any, content_type: str = "application/json") -> None:
            body = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'")
            self.end_headers()
            self.wfile.write(body)

        def _authorized(self) -> bool:
            given = self.headers.get("X-Airlock-Token") or ""
            return hmac.compare_digest(given.encode(), control.token.encode())

        def _parts(self) -> list[str]:
            return [unquote(p) for p in urlparse(self.path).path.strip("/").split("/") if p]

        def do_GET(self) -> None:
            if not self._loopback():
                return self._send(403, {"error": "forbidden"})
            parts = self._parts()
            if parts == []:
                return self._send(200, INDEX_HTML.encode("utf-8"), "text/html; charset=utf-8")
            if parts == ["api", "v1", "health"]:
                return self._send(200, {"ok": True, "version": 1, "name": "airlock"})
            if not self._authorized():
                return self._send(401, {"error": "token_required"})
            if parts == ["api", "v1", "sessions"]:
                return self._send(200, ledger.snapshot())
            if len(parts) == 4 and parts[:3] == ["api", "v1", "sessions"]:
                detail = ledger.snapshot(parts[3])
                if detail is not None:
                    return self._send(200, detail)
            self._send(404, {"error": "not_found"})

        def do_POST(self) -> None:
            if not self._loopback() or self.headers.get("X-Airlock-Client") != "1":
                return self._send(403, {"error": "forbidden"})
            if not self._authorized():
                return self._send(401, {"error": "token_required"})
            parts = self._parts()
            if len(parts) != 5 or parts[:3] != ["api", "v1", "sessions"] or parts[4] != "decisions":
                return self._send(404, {"error": "not_found"})
            if self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
                return self._send(415, {"error": "json_required"})
            session = parts[3]
            if ledger.snapshot(session) is None:
                return self._send(404, {"error": "session_not_found"})
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= MAX_BODY:
                    raise ValueError
                payload = json.loads(self.rfile.read(length))
                if not isinstance(payload, dict):
                    raise ValueError
                if "all" in payload:
                    if payload["all"] not in DECISIONS:
                        raise ValueError
                    applied = ledger.decide_all(session, payload["all"])
                elif isinstance(payload.get("decisions"), dict) and payload["decisions"]:
                    decisions = payload["decisions"]
                    if any(d not in DECISIONS for d in decisions.values()):
                        raise ValueError
                    applied = ledger.decide(session, decisions)
                else:
                    raise ValueError
            except (ValueError, TypeError, json.JSONDecodeError):
                return self._send(400, {"error": "invalid_request"})
            self._send(200, {"applied": applied})

    return Handler


INDEX_HTML = """<!doctype html>
<meta charset="utf-8">
<title>airlock</title>
<style>
body { font: 15px system-ui, sans-serif; max-width: 980px; margin: 1.5rem auto; padding: 0 1rem; }
section { border: 1px solid #bbb; border-radius: .5rem; padding: .8rem 1rem; margin: 1rem 0; }
.finding { border-top: 1px solid #ddd; padding: .6rem 0; }
.all { background: #f4f4f4; border-radius: .4rem; padding: .4rem .6rem; margin-bottom: .4rem; }
.decided { border-top: 1px dashed #bbb; margin-top: .8rem; padding-top: .4rem; color: #555; }
.done { padding: .2rem 0; font-size: 14px; }
section.quiet { border-color: #ddd; color: #555; }
h3 { font-size: 16px; margin: .2rem 0 .4rem; }
button.small { padding: .1rem .5rem; font-size: 12px; }
button.link { border: none; background: none; padding: 0; color: #555; cursor: pointer; font-size: 14px; }
.value { font-family: ui-monospace, monospace; background: #fff3c4; padding: 0 .2rem; }
.ctx { font-family: ui-monospace, monospace; white-space: pre-wrap; overflow-wrap: anywhere; color: #444; }
.meta { color: #666; font-size: 13px; }
button { margin: .2rem .2rem 0 0; padding: .3rem .7rem; }
</style>
<h1>airlock</h1>
<p class="meta">Requests that contain these values are held until you decide. Decisions last for the Claude session.</p>
<div id="root">Loading…</div>
<script>
const root = document.getElementById('root');
const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined) n.textContent = text; return n; };
// The access token comes in the link from `airlock page`, in the fragment (never sent to the server).
const fromHash = new URLSearchParams(location.hash.slice(1)).get('token');
if (fromHash) { sessionStorage.setItem('airlock-token', fromHash); history.replaceState(null, '', location.pathname); }
const TOKEN = sessionStorage.getItem('airlock-token') || '';
const api = (path, init = {}) => fetch(path, {cache: 'no-store', ...init, headers: {...(init.headers || {}), 'X-Airlock-Token': TOKEN}});
const post = (session, body) => api(`/api/v1/sessions/${encodeURIComponent(session)}/decisions`, {
  method: 'POST', headers: {'Content-Type': 'application/json', 'X-Airlock-Client': '1'}, body: JSON.stringify(body)
}).then(load);
const LABELS = [['Send as-is', 'allow'], ['Mask', 'mask'], ['Block', 'block']];
const sourceLine = s => [s.kind.replace('_', ' '), s.tool, s.tool_input].filter(Boolean).join(' · ');
const OUTCOME = {allow: 'sent as-is', mask: 'masked', block: 'blocked'};
const BY = {user: 'by you', timeout: 'on timeout'};
const openDecided = new Set();  // sessions whose decided list is shown; survives the refresh
function pendingRow(session, f, number) {
  const row = el('div', 'finding');
  const head = el('div');
  head.append(el('span', '', number ? `${number}. ` : ''), el('strong', '', f.rule + ' '), el('span', 'value', f.value));
  row.append(head);
  const src = f.sources[f.sources.length - 1];
  if (src) {
    row.append(el('div', 'meta', 'from: ' + sourceLine(src)));
    const ctx = el('div', 'ctx');
    ctx.append(document.createTextNode('…' + src.before), el('span', 'value', f.value), document.createTextNode(src.after + '…'));
    row.append(ctx);
  }
  row.append(el('div', 'meta', `If you don't decide: ${f.on_timeout} in ${Math.ceil(f.seconds_left)} s · ${f.agents.length === 1 ? 'agent' : 'agents'}: ${f.agents.join(', ')}`));
  const buttons = el('div');
  for (const [label, d] of LABELS) { const b = el('button', '', label); b.onclick = () => post(session, {decisions: {[f.key]: d}}); buttons.append(b); }
  row.append(buttons);
  return row;
}
function decidedRow(session, f) {
  const row = el('div', 'done');
  row.append(el('span', '', f.rule + ' '), el('span', 'value', f.value),
             el('span', '', ` → ${OUTCOME[f.decision]} (${BY[f.decided_by] || 'by you'}) `));
  for (const [label, d] of LABELS.filter(([, d]) => d !== f.decision)) {
    const b = el('button', 'small', label); b.onclick = () => post(session, {decisions: {[f.key]: d}}); row.append(b);
  }
  return row;
}
let loading = false;
async function load() {
  if (loading) return;
  loading = true;
  try { await draw(); } finally { loading = false; }
}
async function draw() {
  if (!TOKEN) { root.textContent = 'Open this page with the link that `airlock page` prints.'; return; }
  let list;
  try {
    const r = await api('/api/v1/sessions');
    if (r.status === 401) { root.textContent = 'Access token refused: open this page again with the link that `airlock page` prints.'; return; }
    list = await r.json();
  } catch (e) { root.textContent = 'airlock unavailable'; return; }
  const cards = [];
  if (!list.sessions.length) { root.textContent = 'Nothing held.'; return; }
  const sessions = [...list.sessions].sort((a, b) => (b.pending > 0) - (a.pending > 0));
  for (const summary of sessions) {
    const s = summary.session;
    const r = await api(`/api/v1/sessions/${encodeURIComponent(s)}`);
    if (!r.ok) continue;  // the session went away between the two requests
    const detail = await r.json();
    const waiting = detail.findings.filter(f => f.decision === null);
    const decided = detail.findings.filter(f => f.decision !== null);
    const card = el('section', waiting.length ? '' : 'quiet');
    card.append(el('h2', '', `Session ${s.slice(0, 8)}`));
    if (waiting.length) {
      card.append(el('h3', '', `Needs your decision · ${waiting.length} ${waiting.length === 1 ? 'item' : 'items'}`));
      if (waiting.length > 1) {
        const all = el('div', 'all');
        all.append(el('span', '', `For all ${waiting.length} items: `));
        // send the keys shown, so an item that arrived since the last refresh is never decided unseen
        for (const [label, d] of LABELS) {
          const b = el('button', '', label);
          b.onclick = () => post(s, {decisions: Object.fromEntries(waiting.map(f => [f.key, d]))});
          all.append(b);
        }
        card.append(all);
      }
      waiting.forEach((f, i) => card.append(pendingRow(s, f, waiting.length > 1 ? i + 1 : 0)));
    } else {
      card.append(el('p', 'meta', 'Nothing is waiting for your decision.'));
    }
    if (decided.length) {
      const box = el('div', 'decided');
      const open = openDecided.has(s);
      const toggle = el('button', 'link', `${open ? '▾' : '▸'} Decided this session (${decided.length})`);
      toggle.onclick = () => { open ? openDecided.delete(s) : openDecided.add(s); load(); };
      box.append(toggle);
      if (open) for (const f of decided) box.append(decidedRow(s, f));
      card.append(box);
    }
    cards.push(card);
  }
  root.replaceChildren(...cards);
}
load();
setInterval(load, 1000);
</script>
"""
