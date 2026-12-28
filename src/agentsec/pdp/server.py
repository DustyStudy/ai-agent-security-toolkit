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
in the engine's state store, so replicas sharing it share them. Larger checks also wait their
turn, one per caller at a time (:data:`HEAVY_BYTES`). On the Envoy path all of these count per
identity: every client behind one Envoy is the same caller. Every failure is a non-200 answer,
which every agentsec client reads as ``block``.
"""

from __future__ import annotations

import hashlib
import json
import re
import ssl
import sys
import threading
import time
from collections import Counter
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from agentsec import metrics
from agentsec._aws import AwsError
from agentsec._httpserve import (
    DRAIN_S,
    CappedServer,
    DeadlineHandler,
    conflicting_framing,
    content_length,
    drain_unread,
    has_body,
)
from agentsec.middleware.classifier import EnsembleScanner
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
_LOG_ESCAPES = {c: f"\\x{c:02x}" for c in (*range(0x20), *range(0x7F, 0xA0), ord("\\"))}
_BODYLESS = frozenset({"GET", "HEAD", "DELETE", "OPTIONS"})
_RPC_KEYS = frozenset({"jsonrpc", "id", "method", "params", "result", "error"})
_CALL_KEYS = frozenset({"name", "arguments", "_meta", "task"})
# What an Envoy body may call itself. The upstream decodes it as the client's Content-Type says,
# so any other charset, a second one, or a type that is not JSON can make the upstream read
# another message than the one checked here (UTF-7 hides a tools/call in a tools/list).
_JSON_TYPE = re.compile(
    r"application/(?:json|json-rpc|jsonrequest|[a-z0-9!#$&^_.-]+\+json)"
    r"(?:[ \t]*;[ \t]*charset=(\"?)utf-?8\1)?",
    re.IGNORECASE | re.ASCII,
)


def _folds_to(method: str, target: str = "tools/call") -> bool:
    # Unicode case folding, as Go's EqualFold also maps the Kelvin sign to "k".
    return method.casefold() == target or method.lower() == target


# A check of a body larger than this can take seconds of CPU, all in this process under one GIL.
# Only HEAVY_SLOTS of them run at once, each for another caller, so one caller's large bodies
# do not run every other caller's checks into their clients' 5 s timeout.
# shortcut: a scan that waits for its classifier service keeps its slot (up to that service's 5 s
# timeout a piece); give it back there too if a slow service holds up other checks.
# shortcut: smaller checks are bounded by the in-flight quota only, and with several callers
# flooding at once the rest slow down; run checks in a process pool if that is not enough.
HEAVY_BYTES = 2048
HEAVY_BYTES_CLASSIFIER = 32 * 1024  # for a scan that mostly waits for its classifier
LABEL_BYTES = 128 * 1024  # value labels a small check reads: a few ms, up to 0.1 s for 3 MB
HEAVY_SLOTS = 2
HEAVY_WAIT_S = 30.0


class _NoSlot(RuntimeError):
    """A check that gave its slot back while it waited got no new one in time."""


class _HeavyChecks:
    """The slots large checks run in: the waiting caller served longest ago goes next. A slot is
    for CPU work: a check gives it back (:meth:`idle`) while it waits for DNS or its session."""

    def __init__(self) -> None:
        self._changed = threading.Condition()
        self._running: set[str] = set()
        self._waiting: Counter[str] = Counter()
        # Callers here now -> the number of their last turn. One that just came gets a place
        # behind every caller already waiting, and before the one served last. Not 0: a caller
        # sending one check at a time would then always go before one with several in flight.
        self._served: dict[str, float] = {}
        self._turns = 0
        # .caller: whose slot this thread runs in, if any. .client: whose check it runs.
        self._here = threading.local()

    def _next(self) -> str | None:
        if len(self._running) >= HEAVY_SLOTS:
            return None
        ready = [c for c in self._waiting if c not in self._running]
        return min(ready, key=self._served.__getitem__, default=None)

    def _enter(self, caller: str) -> bool:
        with self._changed:
            self._waiting[caller] += 1
            self._served.setdefault(caller, self._turns - 0.5)
            mine = self._changed.wait_for(lambda: self._next() == caller, HEAVY_WAIT_S)
            self._waiting[caller] -= 1
            if not self._waiting[caller]:
                del self._waiting[caller]
            if mine:
                self._running.add(caller)
                self._turns += 1
                self._served[caller] = self._turns
                self._here.caller = caller
            self._moved(caller)
        return mine

    def _leave(self, caller: str) -> None:
        self._here.caller = None
        with self._changed:
            self._running.discard(caller)
            self._moved(caller)

    def _moved(self, caller: str) -> None:
        if caller not in self._waiting and caller not in self._running:
            self._served.pop(caller, None)
        self._changed.notify_all()

    @contextmanager
    def slot(self, caller: str, size: int, limit: int = HEAVY_BYTES) -> Iterator[bool]:
        """Whether ``caller`` may run a check of ``size`` bytes now; over ``limit``, in its turn.
        Never ask for a slot under a session's lease: the wait can outlast it."""
        self._here.client = caller
        if size <= limit:
            yield True
            return
        mine = self._enter(caller)
        try:
            yield mine
        finally:
            if mine and self._here.caller is not None:  # None: idle() got no slot back
                self._leave(caller)

    @contextmanager
    def turn(self, size: int) -> Iterator[None]:
        """A slot for a check whose body was small but which reads ``size`` bytes of value labels,
        unless this thread has one (:class:`_NoSlot` if none comes). Never under a lease."""
        client = getattr(self._here, "client", None)
        if client is None or getattr(self._here, "caller", None) is not None:
            yield
            return
        with self.slot(client, size, LABEL_BYTES) as mine:
            if not mine:
                raise _NoSlot("no slot for a check that reads many labels")
            yield

    @contextmanager
    def idle(self) -> Iterator[bool]:
        """Give this thread's slot back for a wait that uses no CPU, then wait for a new turn
        (:class:`_NoSlot` if none comes). Yields False, and does nothing, if it has no slot.
        Never under a session's lease, as for :meth:`slot`."""
        caller = getattr(self._here, "caller", None)
        if caller is None:
            yield False
            return
        self._leave(caller)
        try:
            yield True
        finally:  # also after an error: a check whose lookup failed still has work to do
            if not self._enter(caller):
                raise _NoSlot("no slot for a large check")


class PdpServer(CappedServer):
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
        self.tls = tls
        self.envoy_identity_header = envoy_identity_header
        self.caller_concurrent = caller_concurrent
        self.requests_per_minute = requests_per_minute
        self.heavy = _HeavyChecks()
        engine.sessions.idle = self.heavy.idle
        engine.sessions.turn = self.heavy.turn
        super().__init__(address, _Handler, max_concurrent=max_concurrent)

    def get_request(self) -> tuple[Any, Any]:
        sock, addr = self.socket.accept()
        if self.tls is not None:
            # Handshake later, in the request's own thread and under its timeout: done here it
            # would let one silent client stall every accept.
            sock = self.tls.wrap_socket(sock, server_side=True, do_handshake_on_connect=False)
        return sock, addr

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

    def per_minute(self, caller: str) -> int | None:
        """How many checks a minute ``caller`` may ask for (None: no limit)."""
        tenant = self.engine.tenants.get(caller)
        return (tenant and tenant.requests_per_minute) or self.requests_per_minute

    def charge(self, caller: str, client: str | None = None, calls: int = 1) -> int | None:
        """Count ``calls`` checks against the minute alone, as :meth:`admit` does one."""
        per_minute = self.per_minute(caller)
        if per_minute is None:
            return None
        now = time.time()
        key = self._quota_key("rate", client or caller, int(now // 60))
        if self.engine.store.incr(key, calls, ttl=120) > per_minute:
            return max(1, 60 - int(now % 60))
        return None

    def admit(self, caller: str, client: str | None = None) -> int | None:
        """Count one check against ``caller``'s quotas: None if admitted (then :meth:`release`),
        else the seconds to wait. Raises StateError when the store cannot answer. ``client``:
        count for this client of the caller alone, under the caller's limits; release that name
        then."""
        wait = self.charge(caller, client)
        if wait is not None:
            return wait
        tenant = self.engine.tenants.get(caller)
        concurrent = (tenant and tenant.max_concurrent) or self.caller_concurrent
        counted = client or caller
        store = self.engine.store
        active = self._quota_key("active", counted)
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


class _Handler(DeadlineHandler):
    server: PdpServer
    protocol_version = "HTTP/1.1"
    server_version = "agentsec-pdp"
    sys_version = ""
    _consumed = False  # whether the request body has been read

    def deadline_s(self) -> float:
        return self.server.io_timeout_s

    def setup(self) -> None:
        super().setup()  # also starts the whole-request deadline
        self.request.settimeout(self.server.io_timeout_s)  # per read

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib signature
        # As http.server does: a request line may hold terminal escapes or forge a log line.
        message = (format % args).translate(_LOG_ESCAPES)
        sys.stderr.write(f"agentsec pdp: {self.address_string()} {message}\n")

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

    def _chunked(self) -> bool:
        return "chunked" in self.headers.get("Transfer-Encoding", "").lower()

    def _fail(self, status: int, code: str, why: str) -> None:
        self.close_connection = True
        drain = False
        if not self._consumed:
            # The body must not be left unread at close (see drain_unread): read one within
            # the limit first, drain any other after the answer.
            self._consumed = True
            n = content_length(self.headers.get("Content-Length"))
            if not self._chunked() and n is not None and n <= self.server.max_body:
                try:
                    self.rfile.read(n)
                except OSError:
                    pass
            else:
                drain = has_body(self.headers)
        self._send(status, decision("block", code, [why]))
        if drain:
            try:
                self.wfile.flush()
            except OSError:
                return
            drain_unread(self.request, self.headers, max_s=min(DRAIN_S, self.server.io_timeout_s))

    def _body(self) -> bytes | None:
        if conflicting_framing(self.headers):
            self._fail(400, "pdp.bad_request", "Transfer-Encoding with Content-Length")
            return None
        if self._chunked():
            self._fail(
                411, "pdp.bad_request", "chunked bodies are not accepted; send Content-Length"
            )
            return None
        n = content_length(self.headers.get("Content-Length"))
        if n is None:
            self._fail(411, "pdp.bad_request", "Content-Length required")
            return None
        if n > self.server.max_body:
            self._fail(413, "pdp.too_large", f"body over {self.server.max_body} bytes")
            return None
        self._consumed = True
        raw = self.rfile.read(n)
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
                self._fail(self._fault(500), "pdp.error", "internal error")
            except OSError:
                pass

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        # http.server's own 501, to a method with no do_* below: see _fault.
        if code == 501 and self._fault(code) != code:
            self._fail(403, "pdp.bad_request", "HTTP method not supported")
        else:
            super().send_error(code, message, explain)

    def _fault(self, status: int) -> int:
        """The answer to a fault of the PDP's own: ``status`` (a 5xx), but 403 on the Envoy path.
        Envoy with failure_mode_allow lets a request through on a 5xx, not on a 403."""
        return 403 if self.path.startswith(ENVOY_PREFIX) else status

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
        if not self._within_quota(self.server.admit, caller):
            return
        try:
            scans = method in ("check_input", "check_tool_result")
            waits = scans and isinstance(self.server.engine.rules(caller).scanner, EnsembleScanner)
            limit = HEAVY_BYTES_CLASSIFIER if waits else HEAVY_BYTES
            with self.server.heavy.slot(caller, len(raw), limit) as mine:
                if not mine:
                    self._busy()
                    return
                body = json.loads(raw, object_pairs_hook=_unique_keys)
                if not isinstance(body, dict):
                    raise BadRequest("body must be a JSON object")
                # A per-session credential binds the session: the body cannot name another.
                started = time.monotonic()
                out = getattr(self.server.engine, method)(caller, body, session=session)
                _count(out, started)
        except AwsError:  # a ValueError, but ours (the audit key): _dispatch logs it, answers 500
            raise
        except (BadRequest, ValueError) as exc:
            self._send(400, decision("block", "pdp.bad_request", [str(exc)]))
            return
        except _NoSlot:
            self._busy()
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

    def _within_quota(self, take: Callable[..., int | None], *args: Any) -> bool:
        """``take`` (:meth:`PdpServer.admit` or :meth:`PdpServer.charge`) from a quota, or answer
        429 (or the 503 of a store that is down) and return False."""
        try:
            wait = take(*args)
        except StateError:
            self._fail(self._fault(503), "pdp.unavailable", "state store unavailable")
            return False
        if wait is not None:
            self._busy("caller quota reached", wait)
            return False
        return True

    def _busy(self, why: str = "too many large checks are running", wait: int = 1) -> None:
        self._send(429, decision("block", "pdp.rate_limited", [why]), {"Retry-After": str(wait)})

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
        if not _JSON_TYPE.fullmatch((self._one("Content-Type") or "").strip(" \t")):
            why = (
                "needs one JSON Content-Type with no parameter but charset=utf-8; if the client "
                "sent that, add content-type and content-encoding to ext_authz's allowed_headers"
            )
            self._send(403, decision("block", "pdp.bad_request", [why]))
            return
        encodings = self.headers.get_all("Content-Encoding") or ["identity"]
        if [v.strip().lower() for v in encodings] != ["identity"]:  # the upstream would decode it
            self._send(403, decision("block", "pdp.bad_request", ["body has a Content-Encoding"]))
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
        # Everyone behind one Envoy shares its token: one client's share is its identity's.
        client = caller if session is None else f"{caller}\0{session}"
        # Before the parse, which takes CPU from every other client: 1 MB of {} costs 0.1 s.
        if not self._within_quota(self.server.admit, caller, client):
            return
        try:
            with self.server.heavy.slot(client, len(raw)) as mine:
                if mine:
                    self._envoy_calls(caller, client, session, raw)
                else:
                    self._busy()
        except _NoSlot:
            self._busy()
        finally:
            self.server.release(client)

    def _envoy_calls(self, caller: str, client: str, session: str | None, raw: bytes) -> None:
        try:
            # Decoded first: json.loads would also read UTF-16 and UTF-32 bytes.
            message = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_keys)
        except ValueError:
            self._send(403, decision("block", "pdp.bad_request", ["body is not UTF-8 JSON"]))
            return
        messages = message if isinstance(message, list) else [message]
        calls = sum(isinstance(m, dict) and m.get("method") == "tools/call" for m in messages)
        limit = self.server.per_minute(caller)
        if limit is not None and calls > limit:  # no wait would let it in
            why = f"a batch of {calls} tools/call is over the limit of {limit} a minute"
            self._send(403, decision("block", "pdp.rate_limited", [why]))
            return
        # The request itself was counted as one.
        if calls > 1 and not self._within_quota(self.server.charge, caller, client, calls - 1):
            return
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
            except AwsError:  # as in _check
                raise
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
    if client_ca is not None:  # "" (an unset variable) fails here, not serves without mTLS
        ctx.load_verify_locations(client_ca)
        ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx
