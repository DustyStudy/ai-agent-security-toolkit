"""The ASGI entry point: request routing over the gateway's stages."""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

from agentsec.gateway.app import common  # MAX_CONCURRENT_UPSTREAM: one patch point
from agentsec.gateway.app.admin import _Admin
from agentsec.gateway.app.common import HttpError, Receive, Scope, Send
from agentsec.gateway.app.core import _check_framing, _check_origin_host
from agentsec.gateway.app.forwarding import _Forwarding
from agentsec.gateway.identity import IdentityMixin
from agentsec.gateway.identity import client_allowed as _client_allowed
from agentsec.gateway.identity import peer as _peer
from agentsec.gateway.names import owner_key
from agentsec.gateway.policyset import GroupPolicy, PolicySet
from agentsec.gateway.token_exchange import TIMEOUT_S


class Gateway(IdentityMixin, _Admin, _Forwarding):
    """ASGI app. ``transport`` is replaceable so tests can stand in for the upstream."""

    # ------------------------------------------------------------------ ASGI

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return  # lifespan is turned off in serve(); websockets are not served
        send = self._counted(send)
        request_id = uuid.uuid4().hex
        user, peer = None, _peer(scope)
        try:
            _check_framing(scope)  # before every route: /healthz keeps the connection too
            path, method = scope["path"], scope["method"]
            if path == "/healthz" and method == "GET":
                await self._json(send, 200, {"status": "ok"}, request_id)
                return  # exempt: a container probe sends the pod address as Host
            _check_origin_host(scope, self._origins, self._hosts)
            if self.config.allowed_clients and not _client_allowed(
                scope, self.config.allowed_clients
            ):
                raise HttpError(403, "client address not allowed", "client_not_allowed")
            user, groups = await self._identify(scope, request_id)
            # A reload reads and verifies files: off the event loop.
            try:
                policies, gp = await self._off_loop(self._control_pool, self._group_policy, groups)
            except HttpError as e:
                # A user no entry covers, or an expired bundle, is refused before the limiter:
                # budgeted per user, like the allowed_groups refusal.
                if self._refused_audit.allow(user):
                    self._log_rejection(e, request_id, user, peer)
                e.audited = True
                raise
            # Every identified route takes a slot: each writes an audit record, so each counts
            # against the user's limits. The slot covers the chat body read, so stalled uploads
            # count too.
            async with self._slot(owner_key(user)):  # one person, every letter case
                if path == "/v1/models" and method == "GET":
                    self._log_request(
                        "gateway_models_listed", user, groups, policies, gp, request_id,
                        {"action": "allow"},
                    )  # fmt: skip
                    data = [
                        {"id": n, "object": "model", "owned_by": "agentsec"}
                        for n in self.config.upstreams
                        if gp.models is None or n in gp.models
                    ]
                    await self._json(send, 200, {"object": "list", "data": data}, request_id)
                    return
                if path == "/mcp" and self._mcp is not None:
                    if method not in {"POST", "GET", "DELETE"}:
                        raise HttpError(405, "method not allowed", "method_not_allowed")
                    await self._serve_mcp(
                        scope, receive, send, user, groups, policies, gp, request_id
                    )
                    return
                if path != "/v1/chat/completions":
                    raise HttpError(404, "not found", "not_found")
                if method != "POST":
                    raise HttpError(405, "method not allowed", "method_not_allowed")
                try:
                    body = await asyncio.wait_for(
                        self._read_body(receive), self.config.body_timeout_s
                    )
                except TimeoutError:
                    raise HttpError(408, "request body timed out", "body_timeout") from None
                # Policy checks may resolve DNS and the upstream call blocks: keep both off the loop.
                if self._upstream_active >= common.MAX_CONCURRENT_UPSTREAM:
                    raise HttpError(503, "busy", "busy")  # rather than queue behind slow calls
                self._upstream_active += 1
                try:
                    status, payload, stream = await self._off_loop(
                        self._upstream_pool,
                        self._complete, body, user, groups, request_id, policies, gp,
                    )  # fmt: skip
                    if not isinstance(payload, dict):  # holdback: released as it is checked
                        await self._stream_events(send, payload, request_id)
                        return
                finally:
                    self._upstream_active -= 1
        except HttpError as e:
            if not e.audited:
                self._log_rejection(e, request_id, user, peer)
            await self._error(send, e, request_id)
            return
        except OSError as e:
            # Most likely the audit file: an unaudited model call is a gap in the evidence.
            self._log_failure(e, request_id, user, peer)
            await self._error(send, HttpError(503, "unavailable", "unavailable"), request_id)
            return
        except Exception as e:  # noqa: BLE001 - fail closed, never leak internals to the client
            self._log_failure(e, request_id, user, peer)
            await self._error(send, HttpError(500, "internal error", "internal_error"), request_id)
            return
        if stream:
            await self._sse(send, payload, request_id)
        else:
            await self._json(send, status, payload, request_id)

    async def _serve_mcp(
        self,
        scope: Scope,
        receive: Receive,
        send: Send,
        user: str,
        groups: tuple[str, ...],
        policies: PolicySet,
        gp: GroupPolicy,
        request_id: str,
    ) -> None:
        from agentsec.gateway.mcp import Caller

        assert self._mcp is not None  # noqa: S101 - the route checks it
        started = False

        async def tracked(message: dict[str, Any]) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                # Ours replaces any the MCP layer set: it must match the audit record.
                kept = [h for h in message.get("headers", []) if h[0].lower() != b"x-request-id"]
                message = {**message, "headers": [*kept, (b"x-request-id", request_id.encode())]}
            await send(message)

        # Verified when the user was identified, from this same scope.
        assertion = self._assertion(self._proxy_jwt, scope)[1] if self._proxy_jwt else None
        caller = Caller(user, groups, policies, gp, request_id, assertion=assertion)
        # Initialize, session delete and the like leave no record of their own in McpGateway.
        self._log_request(
            "gateway_mcp_request", user, groups, policies, gp, request_id,
            method=scope["method"],
            session=any(k.lower() == b"mcp-session-id" for k, _ in scope.get("headers", [])),
        )  # fmt: skip
        # One deadline for the whole exchange: a stalled body or upstream holds a slot otherwise.
        deadline = self.config.body_timeout_s + 2 * self.config.upstream_timeout_s
        deadline += self.config.approval_wait_s
        if any(u.token_exchange for u in self.config.mcp_upstreams.values()):
            deadline += 2 * TIMEOUT_S  # one token to list the tools, one for the call
        try:
            await asyncio.wait_for(self._mcp.handle(scope, receive, tracked, caller), deadline)
        except TimeoutError:
            if started:
                return  # the answer was on its way; nothing more can be said
            raise HttpError(504, "mcp request timed out", "upstream_timeout") from None
