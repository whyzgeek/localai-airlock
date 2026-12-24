"""mitmproxy addon: hold flagged AI-client requests until the session's findings are decided.

Inspects POST bodies to `/v1/messages` and `/v1/messages/*` on the configured
hosts. Bodies, header values and matched values are never logged.
"""
from __future__ import annotations

import asyncio
import os
import secrets
import sys
import time
from typing import Any

from mitmproxy import ctx, http

from airlock.config import Config, load_config
from airlock.control import ControlServer, ensure_token
from airlock.detect import LocalAIClient
from airlock.json_spans import UnsafeRequest
from airlock.ledger import Ledger
from airlock.pipeline import analyze, apply, session_identity
from airlock.responses import ToolIndex, tool_uses
from airlock.rules import Rules, load_rules

TAG_PREFIX = "x-airlock-"
BLOCK_RESPONSE = (
    b'{"type":"error","error":{"type":"pii_blocked",'
    b'"message":"Request blocked by airlock policy"}}'
)


def log(message: str) -> None:
    """Safe operational events only: ids, counts, rule names, decisions."""
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    print(f"{stamp} airlock: {message}", file=sys.stderr, flush=True)


def build_client(config: Config) -> LocalAIClient:
    return LocalAIClient(
        url=config.localai.url,
        api_key=os.environ.get(config.localai.api_key_env) or None,
        detectors=config.localai.detectors,
        timeout=config.localai.timeout,
    )


def build_rules(config: Config) -> Rules:
    ask = config.ask.rules if config.ask.rules and config.ask.rules.exists() else None
    return load_rules(ask_path=ask, auto_path=config.auto.rules, private=True)


class AirlockAddon:
    def __init__(
        self,
        config: Config | None = None,
        rules: Rules | None = None,
        client: Any = "default",
        ledger: Ledger | None = None,
    ) -> None:
        self.config = config or load_config()
        self.rules = rules if rules is not None else build_rules(self.config)
        self.client = build_client(self.config) if client == "default" else client
        self.ledger = ledger or Ledger(timeout_seconds=self.config.ask.timeout)
        self.salt = secrets.token_bytes(16)
        self.hosts = {h.lower() for h in self.config.proxy.hosts}
        self.control = ControlServer(self.ledger, port=self.config.control.port,
                                     token=ensure_token(self.config.token_path))
        self.tools = ToolIndex()

    def running(self) -> None:
        ask_path = self.config.ask.rules
        if ask_path is None or not ask_path.exists():
            log(f"warning: ask rules file not found: {ask_path}; nothing will be held for review")
        log(f"rules: {len(self.rules.ask)} ask, {len(self.rules.auto)} auto")
        try:
            self.control.start()
        except OSError as exc:
            # Without the control API nothing could ever be decided: stop, and let systemd retry.
            log(f"control API could not start on 127.0.0.1:{self.control.port} ({exc.strerror}); shutting down")
            ctx.master.shutdown()
            return
        log(f"control API on 127.0.0.1:{self.control.port}")

    def done(self) -> None:
        self.control.close()

    def _in_scope(self, request: http.Request) -> bool:
        return request.host.lower().rstrip(".") in self.hosts

    @staticmethod
    def _inspected(request: http.Request) -> bool:
        path = request.path.split("?", 1)[0]
        return path == "/v1/messages" or path.startswith("/v1/messages/")

    @staticmethod
    def _block(flow: http.HTTPFlow) -> None:
        flow.response = http.Response.make(400, BLOCK_RESPONSE, {"Content-Type": "application/json"})

    async def request(self, flow: http.HTTPFlow) -> None:
        """Fail closed: mitmproxy logs a hook's exception and forwards the flow, so catch everything here."""
        try:
            await self._handle(flow)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            log(f"request blocked: {type(exc).__name__}")
            self._block(flow)

    async def _handle(self, flow: http.HTTPFlow) -> None:
        request = flow.request
        if not self._in_scope(request):
            return
        session, agent = "unknown", "unknown"
        headers = {k: v for k, v in request.headers.items()}
        for key in [k for k in request.headers if k.lower().startswith(TAG_PREFIX)]:
            del request.headers[key]
        if not self._inspected(request):
            return
        try:
            analysis = await asyncio.to_thread(
                analyze, self.rules, request.content or b"", self.client, self.salt,
                self.config.localai.required, self.config.localai.entities, self.config.localai.min_score,
                self.tools.snapshot(),
            )
            if analysis.blocked:
                log("request blocked: auto rule or LocalAI block")
                self._block(flow)
                return
            session, agent = session_identity(headers, analysis.root)
            keys = list(dict.fromkeys(h.key for h in analysis.hits))
            decisions: dict[str, str] = {}
            if keys:
                pending = self.ledger.observe(session, agent, analysis.hits)
                if pending:
                    log(f"held: session={session[:8]} pending={len(pending)}")
                decisions = await self.ledger.wait(session, keys)
            updated, status = await asyncio.to_thread(apply, self.rules, analysis, decisions)
        except UnsafeRequest as exc:
            log(f"request blocked: {exc}")
            self._block(flow)
            return
        except asyncio.CancelledError:
            log(f"request cancelled: session={session[:8]}")
            self._block(flow)
            raise
        except Exception as exc:  # fail closed on anything unexpected
            log(f"request blocked: {type(exc).__name__}")
            self._block(flow)
            return
        if status == "blocked":
            log(f"request blocked by decision: session={session[:8]}")
            self._block(flow)
        elif status == "masked":
            request.content = updated

    @staticmethod
    def _discard(flow: http.HTTPFlow) -> None:
        try:
            ctx.master.view.remove([flow])
        except Exception:
            pass

    def response(self, flow: http.HTTPFlow) -> None:
        try:
            if flow.response is not None and self._in_scope(flow.request) and self._inspected(flow.request):
                content = flow.response.get_content(strict=False) or b""
                self.tools.add(tool_uses(content, flow.response.headers.get("content-type", "")))
        except Exception as exc:  # never let bookkeeping break a response
            log(f"tool index skipped: {type(exc).__name__}")
        self._discard(flow)

    def error(self, flow: http.HTTPFlow) -> None:
        self._discard(flow)
