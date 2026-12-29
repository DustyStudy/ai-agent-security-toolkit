"""agentsec gateway: an OpenAI-compatible proxy that enforces policy in front of local models.

Install with ``pip install "ai-agent-security-toolkit[gateway]"`` and run ``agentsec serve``.
Design and limits: docs/design/GATEWAY.md.
"""

from __future__ import annotations

import asyncio
import logging
import socket
import ssl
import sys
import threading
import time
from typing import Any

from agentsec.gateway.app import Gateway, HttpError, UpstreamError, http_transport
from agentsec.gateway.config import ConfigError, GatewayConfig, Upstream, load_config

_LOG = logging.getLogger(__name__)
_WRITE_PIECE = 65536  # an answer body goes to the transport in pieces of this size


if sys.platform == "win32":

    def windows_loop() -> asyncio.AbstractEventLoop:
        """asyncio's proactor event loop, whose listeners survive a failed accept.

        The stock accept loop closes the listening socket on any error, and a client that resets
        its connection before it is accepted causes one: every later connection is refused while
        the process stays up. A selector loop does not have that bug but dies at 512 sockets.
        """

        class Proactor(asyncio.IocpProactor):
            def accept(self, listener: socket.socket) -> asyncio.Future[Any]:
                return asyncio.get_running_loop().create_task(self._accept_one(listener))

            async def _accept_one(self, listener: socket.socket) -> Any:
                while True:
                    pause = 0.0
                    try:
                        accepting = super().accept(listener)
                    except OSError as e:
                        if listener.fileno() == -1:
                            raise
                        if not isinstance(e, ConnectionError):
                            # Out of sockets, say: wait, as asyncio's selector loop does.
                            _LOG.warning("cannot accept connections, retrying: %s", e)
                            pause = 1.0
                    else:
                        try:
                            return await accepting
                        except OSError:  # this connection failed, not the listener
                            if listener.fileno() == -1:
                                raise
                    await asyncio.sleep(pause)

        def on_error(loop: asyncio.AbstractEventLoop, context: dict[str, Any]) -> None:
            # asyncio's helper task repeats an accept error handled above: a traceback per reset.
            task = context.get("future")
            coro = task.get_coro() if isinstance(task, asyncio.Task) else None
            if getattr(coro, "__name__", "") != "accept_coro":
                loop.default_exception_handler(context)

        loop = asyncio.ProactorEventLoop(Proactor())
        loop.set_exception_handler(on_error)
        return loop


def header_timeout_protocol(
    timeout_s: float, write_timeout_s: float = 120.0
) -> type[asyncio.Protocol]:
    """uvicorn's h11 protocol, closing a connection that does not send a request head in time.

    uvicorn only times out a connection that is idle after a response. One that never sends
    a request, or sends a request head a byte at a time, stays open for ever and counts
    towards ``limits.max_connections``: enough of them get everyone else a 503. The body is
    not covered here; ``limits.body_timeout_s`` bounds that once the head has arrived.

    Nor does uvicorn time out a client that does not read its answers. Its connection is
    dropped once it has read nothing for ``write_timeout_s`` to twice that.
    shortcut: progress shows only when the kernel takes more of the answer, on macOS in
    bursts of up to 1 MB, so a client below about 10 KB/s can be dropped at 120 s; ask the
    kernel for its unsent bytes if such clients matter.

    A folded header line (one that starts with a blank) gets 400: h11 joins it to the header
    before it, which a proxy in front may have written itself (the user's groups).
    """
    import h11
    from uvicorn.protocols.http.h11_impl import H11Protocol

    class HeaderTimeoutProtocol(H11Protocol):
        _head_timer: asyncio.TimerHandle | None = None
        _write_timer: asyncio.TimerHandle | None = None
        _stuck = False

        def _in_flight(self) -> bool:
            return self.cycle is not None and not self.cycle.response_complete

        def _arm(self) -> None:
            # One deadline for the whole head: more bytes do not push it back.
            if self._head_timer is None:
                self._head_timer = self.loop.call_later(timeout_s, self._head_timed_out)

        def _disarm(self) -> None:
            if self._head_timer is not None:
                self._head_timer.cancel()
                self._head_timer = None

        def _head_timed_out(self) -> None:
            self._head_timer = None
            if not self._in_flight() and not self.transport.is_closing():
                self.transport.close()

        def _check_writes(self) -> None:
            if self._stuck:  # since the last check, with nothing read in between
                self.transport.abort()  # close() would wait for the client to read the rest
                return
            # A closing connection is still open, and counted, until the client read the rest.
            self._stuck = self.flow.write_paused or self.transport.is_closing()
            self._write_timer = self.loop.call_later(write_timeout_s, self._check_writes)

        def resume_writing(self) -> None:
            self._stuck = False
            super().resume_writing()

        def connection_made(self, transport: Any) -> None:
            super().connection_made(transport)
            self._arm()
            self._check_writes()
            # Private to h11, which shows no folded line once it has joined it. A version without
            # this fails every connection and test_a_folded_header_line_is_refused.
            buffer = self.conn._receive_buffer
            extract = buffer.maybe_extract_lines

            def unfolded() -> list[bytearray] | None:
                lines = extract()
                if any(line.startswith((b" ", b"\t")) for line in lines or ()):
                    raise h11.RemoteProtocolError("folded header line")
                return lines

            buffer.maybe_extract_lines = unfolded  # type: ignore[method-assign]
            # The default without TLS. With it asyncio buffers 512 KiB, and shows progress as rarely.
            transport.set_write_buffer_limits(high=_WRITE_PIECE)
            tls = transport.get_extra_info("ssl_object")
            # uvicorn passes no TLS details to the app: hand it the verified client
            # certificate's CN (ASGI's "tls" extension), for identity mode mtls.
            cn = client_cert_cn(tls.getpeercert()) if tls is not None else None
            inner = self.app

            async def app(scope: Any, receive: Any, send: Any) -> None:
                if tls is not None:
                    scope.setdefault("extensions", {})["tls"] = {"client_cert_cn": cn}

                async def send_pieces(message: Any) -> None:
                    # Written whole, a big answer shows no progress until all of it is read, and
                    # a slow reader looks like one that stopped. send waits between the pieces.
                    body = message.get("body", b"")
                    last = max(0, len(body) - 1) // _WRITE_PIECE * _WRITE_PIECE
                    for i in range(0, last, _WRITE_PIECE):
                        piece = body[i : i + _WRITE_PIECE]
                        await send({"type": message["type"], "body": piece, "more_body": True})
                    await send(message | {"body": body[last:]} if last else message)

                await inner(scope, receive, send_pieces)

            self.app = app

        def data_received(self, data: bytes) -> None:
            super().data_received(data)
            if self._in_flight():
                self._disarm()
            else:
                self._arm()  # between requests on a kept-alive connection, a new head began

        def on_response_complete(self) -> None:
            # Idle now: uvicorn's own keep-alive timer takes over until the next byte.
            self._disarm()
            super().on_response_complete()
            if not self._in_flight() and self.conn.trailing_data[0]:
                self._arm()  # part of the next head arrived with the last request

        def connection_lost(self, exc: Exception | None) -> None:
            self._disarm()
            if self._write_timer is not None:
                self._write_timer.cancel()
            super().connection_lost(exc)

    return HeaderTimeoutProtocol


def client_cert_cn(cert: dict[str, Any] | None) -> str | None:
    """The subject CN of a certificate ``SSLObject.getpeercert()`` verified, or None.

    None when there is no certificate (it was not asked for) or the subject has no CN or
    more than one: an ambiguous subject never matches identity.mtls.allowed_cns.
    """
    if not cert:
        return None
    cns = [v for rdn in cert.get("subject", ()) for k, v in rdn if k == "commonName"]
    return cns[0] if len(cns) == 1 else None


def serve(config: GatewayConfig) -> None:
    """Run the gateway with uvicorn (the ``gateway`` extra)."""
    try:
        import uvicorn
    except ImportError as e:  # pragma: no cover - depends on the install
        raise SystemExit(
            'agentsec serve needs the gateway extra: pip install "ai-agent-security-toolkit[gateway]"'
        ) from e
    loop = "auto"
    if sys.platform == "win32":
        if not hasattr(uvicorn.Config, "get_loop_factory"):
            raise SystemExit("agentsec serve on Windows needs uvicorn 0.36 or later")
        loop = "agentsec.gateway:windows_loop"
    from agentsec.gateway.identity import check_identity

    check_identity(config)  # 1.0: header identity mode without header_secret refuses to start
    gateway = Gateway(config)
    if config.admin_port is not None:
        admin = uvicorn.Server(
            uvicorn.Config(
                gateway.admin,
                host=config.admin_host,
                port=config.admin_port,
                interface="asgi3",  # a bound method: uvicorn would guess ASGI2 and fail
                proxy_headers=False,
                server_header=False,
                loop=loop,
                http="h11",
                ws="none",
                lifespan="off",
                log_level="warning",
            )
        )
        # A daemon thread: it stops with the main server. Outside the main thread uvicorn
        # installs no signal handlers, so Ctrl+C still reaches the main server.
        thread = threading.Thread(target=admin.run, name="agentsec-admin", daemon=True)
        thread.start()
        deadline = time.monotonic() + 10
        while not admin.started and thread.is_alive() and time.monotonic() < deadline:
            time.sleep(0.05)
        if not admin.started:
            # A port in use, say: refuse to run without the readiness and metrics configured.
            raise SystemExit(
                f"admin listener failed to start on {config.admin_host}:{config.admin_port}"
            )
    try:
        uvicorn.run(
            gateway,
            host=config.host,
            port=config.port,
            ssl_certfile=config.tls_cert_file,
            ssl_keyfile=config.tls_key_file,
            # mtls: a client without a certificate from this CA never completes the handshake.
            ssl_ca_certs=config.mtls_ca_file,
            ssl_cert_reqs=ssl.CERT_REQUIRED if config.mtls_ca_file else ssl.CERT_NONE,
            # The trusted-header check reads the TCP peer. With proxy_headers on, uvicorn
            # would replace it with a client-supplied X-Forwarded-For and defeat that check.
            proxy_headers=False,
            server_header=False,
            loop=loop,
            # The strict pure-Python h11 parser, with a deadline for the request head and for a
            # client that stops reading. Gateway refuses the CL+TE requests h11 accepts.
            http=header_timeout_protocol(config.header_timeout_s, config.upstream_timeout_s),
            # The gateway serves no websockets. Left on, uvicorn hands an upgrade request to
            # another protocol object, outside the head deadline and the rest of this setup.
            ws="none",
            lifespan="off",
            workers=1,  # one audit chain per process: scale out with replicas, not workers
            # Unauthenticated connections are otherwise unbounded: above the cap uvicorn
            # answers 503 before the gateway (and its per-user limits) ever sees the request.
            limit_concurrency=config.max_connections,
            # Without it a SIGTERM waits for every open stream, until the orchestrator kills
            # us. uvicorn takes whole seconds.
            timeout_graceful_shutdown=max(1, round(config.shutdown_timeout_s)),
            log_level="info",
        )
    finally:
        gateway.close(config.shutdown_timeout_s)  # queued SIEM records go out, or are counted


__all__ = [
    "ConfigError",
    "Gateway",
    "GatewayConfig",
    "HttpError",
    "Upstream",
    "UpstreamError",
    "client_cert_cn",
    "header_timeout_protocol",
    "http_transport",
    "load_config",
    "serve",
]
