"""The PDP over HTTP: ``agentsec pdp serve``.

* ``POST /v1/check/{input,tool-call,tool-result,output}`` with ``Authorization: Bearer <token>``
  (spec: ``openapi.yaml`` beside this file, also served at ``GET /v1/openapi.yaml``).
* ``/envoy/ext_authz/...``: Envoy's HTTP ``ext_authz`` filter (see docs/PDP.md). Envoy sends
  the client's method, path and (with ``with_request_body``) body; an MCP ``tools/call`` in
  the body is checked as a tool call. 200 allows, 403 denies. Authenticated by the
  ``x-agentsec-pdp-token`` header, which Envoy's ``headers_to_add`` sets (and so overrides any
  client copy). Static tokens only: the session here comes from the identity header, so a
  per-session credential (which binds its own session) is refused.
* ``GET /healthz``: no auth, no detail.

Limits: a body over ``max_body`` bytes is 413, a request without Content-Length is 411, a
slow client times out after ``io_timeout_s``, more than ``max_concurrent`` connections open
(a ceiling on threads, taken before the caller is known) are dropped. Per caller, after
authentication: more than ``caller_concurrent`` checks in flight, or ``requests_per_minute``
in a minute, are 429 with ``Retry-After``; a tenant entry may set its own. Quotas are counted
in the engine's state store, so replicas sharing it share them. Every failure is a non-200
answer, which every agentsec client reads as ``block``.
"""

from __future__ import annotations

import hashlib
import json
import socket
import ssl
import sys
import threading
import time
from collections.abc import Mapping
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from agentsec import metrics
from agentsec.pdp.auth import ENVOY_TOKEN_HEADER, authenticate, bearer_token
from agentsec.pdp.auth import MIN_TOKEN_CHARS as MIN_TOKEN_CHARS  # re-exported
from agentsec.pdp.auth import load_tokens as load_tokens  # re-exported
from agentsec.pdp.engine import BadRequest, Engine, decision
from agentsec.sandbox.policy_hook import is_loopback as _is_loopback
from agentsec.sandbox.policy_hook import unique_keys as _unique_keys
from agentsec.state import StateError

SPEC = Path(__file__).with_name("openapi.yaml")
ACTIVE_TTL_S = 900  # a crashed replica's in-flight count is forgotten after this
ENVOY_PREFIX = "/envoy/ext_authz"
_CHECKS = {
    "/v1/check/input": "check_input",
    "/v1/check/tool-call": "check_tool_call",
    "/v1/check/tool-result": "check_tool_result",
    "/v1/check/output": "check_output",
}
_BODYLESS = frozenset({"GET", "HEAD", "DELETE", "OPTIONS"})
_RPC_KEYS = frozenset({"jsonrpc", "id", "method", "params", "result", "error"})
_CALL_KEYS = frozenset({"name", "arguments", "_meta", "task"})
# Most of a rejected body read and discarded (see _Handler._reject). 64 KiB still lost 1-4
# answers in 20 to a reset on a 256 KiB body (Windows); the time limit is what bounds the cost.
_DRAIN_BYTES = 1024 * 1024
_DRAIN_S = 1.0  # and for at most this long


def _folds_to(method: str, target: str = "tools/call") -> bool:
    # Unicode case folding, as Go's EqualFold also maps the Kelvin sign to "k".
    return method.casefold() == target or method.lower() == target


class PdpServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128

    def __init__(
        self,
        address: tuple[str, int],
        engine: Engine,
        tokens: Mapping[str, str],
        *,
        max_body: int = 1 << 20,
        io_timeout_s: float = 10.0,
        max_concurrent: int = 256,
        tls: ssl.SSLContext | None = None,
        allow_plain_http: bool = False,
        envoy_identity_header: str | None = None,
        caller_concurrent: int = 16,
        requests_per_minute: int | None = None,
    ) -> None:
        """``envoy_identity_header``: a header Envoy sets from the client's authenticated
        identity (a jwt_authn claim, the mTLS SAN). An Envoy ``tools/call`` needs it: taint and
        call limits are kept per identity, not per ``mcp-session-id``, which the client picks
        and could change to start clean. Without it, every Envoy ``tools/call`` is 403."""
        if not tokens:
            raise ValueError("the PDP needs at least one caller token")
        if tls is None and not allow_plain_http and not _is_loopback(address[0]):
            raise ValueError(
                "plain HTTP only on a loopback address: give a TLS certificate and key, or "
                "--allow-plain-http behind a TLS-terminating proxy or mesh"
            )
        self.engine = engine
        self.tokens = tokens
        self.max_body = max_body
        self.io_timeout_s = io_timeout_s
        if caller_concurrent < 1 or (requests_per_minute is not None and requests_per_minute < 1):
            raise ValueError("per-caller quotas must be at least 1")
        self.slots = threading.BoundedSemaphore(max_concurrent)
        self.tls = tls
        self.envoy_identity_header = envoy_identity_header
        self.caller_concurrent = caller_concurrent
        self.requests_per_minute = requests_per_minute
        super().__init__(address, _Handler)

    def get_request(self) -> tuple[Any, Any]:
        sock, addr = self.socket.accept()
        if self.tls is not None:
            # Handshake later, in the request's own thread and under its timeout: done here it
            # would let one silent client stall every accept.
            sock = self.tls.wrap_socket(sock, server_side=True, do_handshake_on_connect=False)
        return sock, addr

    def process_request(self, request: Any, client_address: Any) -> None:
        # The slot is taken here, before a thread starts, so a client stalling in the TLS
        # handshake or the headers holds a slot too: never more than max_concurrent threads.
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def caller(self, presented: str | None) -> str | None:
        """The caller a static token names (the Envoy path), or None. A per-session credential
        is refused: its bound session would be swapped for the client's identity header."""
        ident = authenticate(self.tokens, presented, sessions=False)
        return None if ident is None else ident.caller

    def identify(self, presented: str | None) -> tuple[str, str | None] | None:
        """(caller, the session its credential binds or None), or None when unknown. Looked
        up per request in the live token source: a rotated token works without a restart."""
        ident = authenticate(self.tokens, presented)
        return None if ident is None else (ident.caller, ident.session)

    def _quota_key(self, kind: str, caller: str, *rest: object) -> str:
        digest = hashlib.sha256(caller.encode()).hexdigest()[:32]  # names stay out of the store
        return ":".join([f"quota.{kind}", digest, *map(str, rest)])

    def admit(self, caller: str) -> int | None:
        """Count a check against ``caller``'s quotas: None if admitted (then :meth:`release`),
        else the seconds to wait. Raises StateError when the store cannot answer."""
        tenant = self.engine.tenants.get(caller)
        concurrent = (tenant and tenant.max_concurrent) or self.caller_concurrent
        per_minute = (tenant and tenant.requests_per_minute) or self.requests_per_minute
        store = self.engine.store
        if per_minute is not None:
            now = time.time()
            minute = int(now // 60)
            if store.incr(self._quota_key("rate", caller, minute), ttl=120) > per_minute:
                return max(1, 60 - int(now % 60))
        active = self._quota_key("active", caller)
        if store.incr(active, ttl=ACTIVE_TTL_S) > concurrent:
            store.incr(active, -1, ttl=ACTIVE_TTL_S)
            return 1
        return None

    def release(self, caller: str) -> None:
        active = self._quota_key("active", caller)
        # Every incr passes the TTL: one that recreates an expired key must not leave it
        # without one, or leaked slots would lock the caller out for good.
        # shortcut: the window is fixed from the key's creation (StateStore has no expire to
        # refresh it on admit, as gateway/shared.py does); add one if checks can outlast it.
        try:
            if self.engine.store.incr(active, -1, ttl=ACTIVE_TTL_S) < 0:
                # The count expired under this request, so it was not in it: undo this one.
                self.engine.store.incr(active, ttl=ACTIVE_TTL_S)
        except StateError:
            pass  # the count expires on its own


class _Handler(BaseHTTPRequestHandler):
    server: PdpServer
    protocol_version = "HTTP/1.1"
    server_version = "agentsec-pdp"
    sys_version = ""
    _consumed = False  # whether the request body has been read

    def setup(self) -> None:
        super().setup()
        self.request.settimeout(self.server.io_timeout_s)
        # The timeout above is per read: a client sending a byte just inside it would hold its
        # slot for ever. So the whole request (TLS handshake, headers, body) gets io_timeout_s.
        self._deadline = threading.Timer(self.server.io_timeout_s, self._expire)
        self._deadline.daemon = True
        self._deadline.start()

    def _expire(self) -> None:
        try:
            socket.socket.shutdown(self.request, socket.SHUT_RDWR)  # the raw socket, TLS or not
        except OSError:
            pass

    def finish(self) -> None:
        self._deadline.cancel()
        super().finish()

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib signature
        sys.stderr.write(f"agentsec pdp: {self.address_string()} {format % args}\n")

    def _send(
        self, status: int, body: dict[str, Any] | bytes, headers: dict[str, str] | None = None
    ) -> None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self._deadline.cancel()
        self.send_response(status)
        kind = "application/json" if isinstance(body, dict) else "application/yaml"
        self.send_header("Content-Type", (headers or {}).get("Content-Type", kind))
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (headers or {}).items():
            if k != "Content-Type":
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _fail(self, status: int, code: str, why: str) -> None:
        self.close_connection = True
        if not self._consumed:
            # Read a body within the limit first: closing on unread data makes the OS send a
            # reset, and the client may lose the answer (Windows does).
            length = self.headers.get("Content-Length", "")
            if length.isascii() and length.isdigit() and int(length) <= self.server.max_body:
                try:
                    self.rfile.read(int(length))
                except OSError:
                    pass
            self._consumed = True
        self._send(status, decision("block", code, [why]))

    def _reject(self, status: int, code: str, why: str) -> None:
        """Answer a request whose body will not be read, then discard a bounded part of it.

        Closing on unread data makes the OS reset the connection, and the client may lose the
        answer (Windows does): so stop writing, then drain at most _DRAIN_BYTES for at most
        _DRAIN_S. The drained bytes are never parsed, and a stalled client is dropped."""
        self._consumed = True
        self._fail(status, code, why)
        length = self.headers.get("Content-Length", "")
        left = int(length) if length.isascii() and length.isdigit() else _DRAIN_BYTES
        left = min(left, _DRAIN_BYTES)
        end = time.monotonic() + min(_DRAIN_S, self.server.io_timeout_s)
        try:
            self.wfile.flush()
            socket.socket.shutdown(self.request, socket.SHUT_WR)  # the raw socket, TLS or not
            while left > 0 and (wait := end - time.monotonic()) > 0:
                self.request.settimeout(wait)
                chunk = self.request.recv(min(left, 16384))
                if not chunk:
                    break
                left -= len(chunk)
        except OSError:  # a timeout, a reset or a TLS error: the answer is sent, stop here
            pass

    def _body(self) -> bytes | None:
        self._consumed = True
        if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
            self._reject(
                411, "pdp.bad_request", "chunked bodies are not accepted; send Content-Length"
            )
            return None
        length = self.headers.get("Content-Length")
        if length is None or not (length.isascii() and length.isdigit()):
            self._reject(411, "pdp.bad_request", "Content-Length required")
            return None
        if int(length) > self.server.max_body:
            self._reject(413, "pdp.too_large", f"body over {self.server.max_body} bytes")
            return None
        raw = self.rfile.read(int(length))
        self._deadline.cancel()  # the request is in: checking it may take longer
        return raw

    def _dispatch(self) -> None:
        # One request per connection: an idle keep-alive connection would hold its slot.
        self.close_connection = True
        self._consumed = False
        try:
            path = self.path.split("?", 1)[0]
            if path == "/healthz" and self.command in ("GET", "HEAD"):
                self._send(200, {"status": "ok"})
            elif path == "/v1/openapi.yaml" and self.command in ("GET", "HEAD"):
                self._send(200, SPEC.read_bytes())
            elif path == "/metrics" and self.command in ("GET", "HEAD"):
                self._metrics()
            elif path == ENVOY_PREFIX or path.startswith(ENVOY_PREFIX + "/"):
                self._envoy()
            elif path in _CHECKS and self.command == "POST":
                self._check(_CHECKS[path])
            elif path in _CHECKS:
                self._fail(405, "pdp.bad_request", "use POST")
            else:
                self._fail(404, "pdp.bad_request", "no such endpoint")
        except Exception as exc:  # noqa: BLE001 - any failure must answer, and deny
            self.log_message("error %s: %s", type(exc).__name__, exc)
            try:
                self._fail(500, "pdp.error", "internal error")
            except OSError:
                pass

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _dispatch

    def _check(self, method: str) -> None:
        auth = self.headers.get("Authorization", "")
        ident = self.server.identify(bearer_token(auth))
        if ident is None:
            self._fail(401, "pdp.unauthorized", "missing or unknown bearer token")
            return
        caller, session = ident
        raw = self._body()
        if raw is None:
            return
        if not self._admitted(caller):
            return
        try:
            body = json.loads(raw, object_pairs_hook=_unique_keys)
            if not isinstance(body, dict):
                raise BadRequest("body must be a JSON object")
            # A per-session credential binds the session: the body cannot name another.
            started = time.monotonic()
            out = getattr(self.server.engine, method)(caller, body, session=session)
            _count(out, started)
        except (BadRequest, ValueError) as exc:
            self._send(400, decision("block", "pdp.bad_request", [str(exc)]))
            return
        finally:
            self.server.release(caller)
        self._send(200, out)

    def _metrics(self) -> None:
        """Prometheus text; the same bearer token as the checks (label values carry no input)."""
        if self.server.identify(bearer_token(self.headers.get("Authorization", ""))) is None:
            self._fail(401, "pdp.unauthorized", "missing or unknown bearer token")
            return
        self._send(
            200,
            metrics.render().encode(),
            {"Content-Type": "text/plain; version=0.0.4; charset=utf-8"},
        )

    def _admitted(self, caller: str) -> bool:
        """Take a quota slot for ``caller``, or answer 429 (or 503) and return False."""
        try:
            wait = self.server.admit(caller)
        except StateError:
            self._fail(503, "pdp.unavailable", "state store unavailable")
            return False
        if wait is not None:
            self._send(
                429,
                decision("block", "pdp.rate_limited", ["caller quota reached"]),
                {"Retry-After": str(wait)},
            )
            return False
        return True

    def _one(self, name: str) -> str | None:
        # Two copies are ambiguous (a proxy may append its own after the client's): none.
        values = self.headers.get_all(name) or []
        return values[0] if len(values) == 1 else None

    def _envoy(self) -> None:
        caller = self.server.caller(self._one(ENVOY_TOKEN_HEADER))
        if caller is None:
            self._fail(401, "pdp.unauthorized", f"missing or unknown {ENVOY_TOKEN_HEADER}")
            return
        if (
            self.command in _BODYLESS
            and self.headers.get_all("Content-Length") in (None, ["0"])  # one copy, or none
            and "Transfer-Encoding" not in self.headers  # a chunked body is still a body
        ):
            self._send(200, decision("allow", None, []))  # no message to inspect
            return
        partial = [v.lower() for v in self.headers.get_all("x-envoy-auth-partial-body") or []]
        if partial not in ([], ["false"]):  # a client's "false" before Envoy's "true" included
            self._fail(
                403, "pdp.partial_body", "Envoy sent part of the body; raise max_request_bytes"
            )
            return
        raw = self._body()
        if raw is None:
            return
        if not raw:
            self._send(
                403,
                decision("block", "pdp.no_body", ["no body: set with_request_body in ext_authz"]),
            )
            return
        try:
            message = json.loads(raw, object_pairs_hook=_unique_keys)
        except ValueError:
            self._send(403, decision("block", "pdp.bad_request", ["body is not JSON"]))
            return
        # The session is the identity Envoy authenticated, never the client's mcp-session-id:
        # a client that picks a fresh session id would start with no taint and fresh limits.
        # Every client behind one Envoy shares its token, so there is no other identity.
        header = self.server.envoy_identity_header
        session = self._one(header) if header is not None else None
        # Envoy joins a client's copy and the one it appends into one "a,b" value: whoever
        # picks "a" would get a fresh identity, with no taint and fresh limits.
        if header is not None and (not session or "," in session):
            why = f"no single {header} header"
            self._send(403, decision("block", "pdp.no_identity", [why]))
            return
        if not self._admitted(caller):
            return
        try:
            self._envoy_calls(caller, message, session)
        finally:
            self.server.release(caller)

    def _envoy_calls(self, caller: str, message: Any, session: str | None) -> None:
        messages = message if isinstance(message, list) else [message]
        verdicts = []
        for m in messages:
            # Exact key names only: Go's encoding/json (mcp-go and others) also matches "Method"
            # or "METHOD", case-folded, last copy winning, so it would run a call read here as
            # something else.
            if not isinstance(m, dict) or not m.keys() <= _RPC_KEYS:
                self._send(403, decision("block", "pdp.bad_request", ["not a JSON-RPC message"]))
                return
            method = m.get("method")
            if isinstance(method, str) and method != "tools/call" and _folds_to(method):
                self._send(403, decision("block", "pdp.bad_request", ["method is not exact"]))
                return
            if method != "tools/call":
                continue
            if not session:
                why = "start the PDP with --envoy-identity-header to check Envoy tool calls"
                self._send(403, decision("block", "pdp.no_identity", [why]))
                return
            params = m.get("params")
            if not isinstance(params, dict) or not params.keys() <= _CALL_KEYS:
                why = "tools/call params must be an object of name, arguments, _meta, task"
                self._send(403, decision("block", "pdp.bad_request", [why]))
                return
            try:
                started = time.monotonic()
                out = self.server.engine.check_tool_call(
                    caller,
                    {
                        "tool": params.get("name"),
                        "arguments": params.get("arguments", {}),
                        "session_id": session,
                        "call_id": str(m.get("id", "")),
                    },
                    session=session,  # authenticated by Envoy: it binds the session
                )
            except (BadRequest, ValueError) as exc:
                self._send(403, decision("block", "pdp.bad_request", [str(exc)]))
                return
            _count(out, started)
            if out["action"] not in ("allow", "log"):
                self._send(403, out)  # ask: Envoy has no one to ask
                return
            verdicts.append(out)
        headers = {"x-agentsec-decision": verdicts[0]["action"] if verdicts else "allow"}
        if len(verdicts) == 1 and verdicts[0].get("credential"):
            headers["x-agentsec-credential"] = verdicts[0]["credential"]
        self._send(200, decision("allow", None, []), headers)


def _count(out: Mapping[str, Any], started: float) -> None:
    metrics.record_decision(
        "pdp", out["action"], out.get("reason_code"), time.monotonic() - started
    )


def tls_context(cert: str, key: str, client_ca: str | None = None) -> ssl.SSLContext:
    """Server TLS; with ``client_ca``, callers must also present a certificate it signed."""
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert, key)
    if client_ca:
        ctx.load_verify_locations(client_ca)
        ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx
