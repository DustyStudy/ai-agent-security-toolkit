"""Regression pins for the gateway bypass classes published against AI gateways in 2026.

Nothing here was found broken: these hold the properties that keep the gateway out of each class.

1. Auth fail-open (the CVE-2026-59822 class): a rejected, malformed or repeated credential,
   or a verifier that raises, is a refusal and never an identity.
2. Public-route confusion (the ``?.well-known`` trick): only ``GET /healthz``, matched as an
   exact path, is served without an identity.
3. Privilege escalation by request fields: headers beside a signed proxy assertion do not
   change who the user is or which groups they have.
4. Header identity counts only from a loopback proxy, and only when sent once.
"""

from __future__ import annotations

import asyncio
import importlib.util
import json

import pytest

from agentsec.gateway import Gateway
from agentsec.middleware.audit import MemorySink
from tests.test_gateway import USER, FakeUpstream, call, chat, write_config

HAS_MCP = importlib.util.find_spec("mcp") is not None
MCP = "mcp_upstreams:\n  docs: {url: 'https://docs.internal/mcp'}\n" if HAS_MCP else ""
needs_mcp = pytest.mark.skipif(not HAS_MCP, reason="/mcp is only routed with the mcp extra")
CHAT = "/v1/chat/completions"
ROUTES = [
    ("POST", CHAT),
    ("GET", "/v1/models"),
    pytest.param("POST", "/mcp", marks=needs_mcp),
]
JSON = [(b"content-type", b"application/json")]
UNKNOWN = "agt_" + "A" * 43  # token-shaped, never issued
OUTSIDE = "10.20.30.40"  # not loopback
# Every audit event a request that was never identified may leave behind.
REFUSAL_EVENTS = {"gateway_start", "gateway_auth_failed", "gateway_rejected", "gateway_error"}


def gateway(tmp_path, extra=MCP):
    upstream, sink = FakeUpstream(), MemorySink()
    app = Gateway(
        write_config(tmp_path, extra),
        transport=upstream,
        sink=sink,
        allow_unprotected_header_identity=True,
    )
    return app, sink, upstream


def attempt(app, method, path, headers, peer="127.0.0.1"):
    body = chat() if path == CHAT else {"name": "x"} if method == "POST" else None
    return call(app, path, body=body, method=method, headers=[*headers, *JSON], peer=peer)


def ask(app, path, *, method="GET", headers=(), query=b"", raw_path=None, raw=b""):
    """Like ``call``, with the scope keys a server fills from the request line, and raw bytes."""
    scope = {
        "type": "http",
        "method": method,
        "path": path,
        "raw_path": path.encode() if raw_path is None else raw_path,
        "query_string": query,
        "headers": list(headers),
        "client": ("127.0.0.1", 5555),
    }
    sent = []

    async def receive():
        return {"type": "http.request", "body": raw, "more_body": False}

    async def send(message):
        sent.append(message)

    asyncio.run(app(scope, receive, send))
    return sent[0]["status"], json.loads(b"".join(m.get("body", b"") for m in sent[1:]))


def assert_refused(result, sink, upstream, statuses=(401,)):
    status, body = result
    assert status in statuses and "error" in body
    assert upstream.requests == []
    assert {r["event"] for r in sink.records} <= REFUSAL_EVENTS


# ------------------------------------------------------- 1. auth fail-open (CVE-2026-59822)

BAD_AUTHORIZATION = [
    [],
    [b""],
    [b"Bearer"],
    [b"Bearer "],
    [b"Bearer x"],
    [b"Bearer null"],
    [b"Bearer agt_"],
    [f"Bearer {UNKNOWN}".encode()],
    [f"bearer {UNKNOWN}".encode()],
    [f"Token {UNKNOWN}".encode()],
    [UNKNOWN.encode()],
    [b"Basic YWxpY2U6eA=="],
    [b"Bearer \xff\xfe"],
    [f"Bearer {UNKNOWN}".encode()] * 2,
    [b"Bearer x", f"Bearer {UNKNOWN}".encode()],
]


@pytest.mark.parametrize(("method", "path"), ROUTES)
@pytest.mark.parametrize("values", BAD_AUTHORIZATION)
@pytest.mark.parametrize("peer", [OUTSIDE, "127.0.0.1"])
def test_a_bad_authorization_header_is_never_an_identity(tmp_path, method, path, values, peer):
    app, sink, upstream = gateway(tmp_path)
    headers = [(b"authorization", v) for v in values]
    assert_refused(attempt(app, method, path, headers, peer), sink, upstream)


def proxy_jwt_gateway(tmp_path):
    pytest.importorskip("jwt")
    from tests.test_l1_proxy_jwt import oidc_gateway as build

    app, sink = build(tmp_path)
    return app, sink, app._transport


def test_a_valid_assertion_is_accepted_only_as_exactly_one_header(tmp_path):
    from tests.test_l1_proxy_jwt import HEADER, bearer, token

    app, sink, upstream = proxy_jwt_gateway(tmp_path)
    good = token()
    assert attempt(app, "GET", "/v1/models", bearer(good), OUTSIDE)[0] == 200  # the control
    upstream.requests.clear()
    sink.records.clear()
    for headers in (
        bearer(good) * 2,
        [*bearer(good), (HEADER.encode(), b"x")],
        [(HEADER.encode(), b"x"), *bearer(good)],
        bearer(f"{good} x"),
        bearer(f"{good},{good}"),
        bearer(good[:-1]),
        bearer(good + "A"),
        bearer(good.swapcase()),
        [(b"authorization", good.encode())],
        [(b"authorization", f"Bearer {good}".encode())],
        [(b"x-api-key", good.encode())],
        [(b"cookie", f"{HEADER}={good}".encode())],
    ):
        for method, path in (("POST", CHAT), ("GET", "/v1/models")):
            assert_refused(attempt(app, method, path, headers, OUTSIDE), sink, upstream)


def test_proxy_jwt_mode_refuses_every_bad_assertion(tmp_path):
    from tests.test_l1_proxy_jwt import HEADER, b64, bearer, token

    app, sink, upstream = proxy_jwt_gateway(tmp_path)
    good = token()
    assert attempt(app, "GET", "/v1/models", bearer(good), OUTSIDE)[0] == 200  # the control
    sink.records.clear()
    unsigned = f"{b64({'alg': 'none'})}.{b64({'sub': 'alice', 'groups': ['eng']})}."
    cases = [
        *BAD_AUTHORIZATION,
        [good.encode()] * 2,
        [good.encode(), b"x"],
        [f"{good} x".encode()],
        [good[:-2].encode()],
        [f"Bearer {good}".encode()],
        [unsigned.encode()],
        [b"a.b.c"],
    ]
    for values in cases:
        headers = [(HEADER.encode(), v) for v in values]
        # The identity headers of header mode count for nothing here, from any peer.
        for extra, peer in (([], OUTSIDE), (USER, "127.0.0.1")):
            for method, path in (("POST", CHAT), ("GET", "/v1/models")):
                result = attempt(app, method, path, [*headers, *extra], peer)
                assert_refused(result, sink, upstream)


@pytest.mark.parametrize("error", [RuntimeError("boom"), KeyError("kid"), OSError("idp down")])
def test_a_proxy_jwt_verifier_that_raises_is_a_refusal(tmp_path, monkeypatch, error):
    from tests.test_l1_proxy_jwt import bearer, token

    app, sink, upstream = proxy_jwt_gateway(tmp_path)

    def verify(_token):
        raise error

    monkeypatch.setattr(app._proxy_jwt, "verify", verify)
    for method, path in (("POST", CHAT), ("GET", "/v1/models")):
        result = attempt(app, method, path, bearer(token()), OUTSIDE)
        assert_refused(result, sink, upstream, statuses=(500, 503))


# ------------------------------------------- 2. public-route confusion (``?.well-known``)

# (path, query_string, raw_path): what an ASGI server could hand over for a request line that
# tries to look like the one public route, or like a route some other layer treats as public.
CONFUSED = [
    ("/mcp", b".well-known", None),
    ("/mcp", b"/healthz", None),
    ("/mcp", b".well-known/oauth-protected-resource", None),
    (CHAT, b".well-known", None),
    (CHAT, b"/healthz", None),
    ("/v1/models", b"/healthz", None),
    # The same, from a server that did not split the query off the path.
    ("/mcp?.well-known", b"", None),
    ("/mcp?/healthz", b"", None),
    ("/healthz?/../mcp", b"", None),
    # Dot segments and encoded slashes, both as sent and as a server would decode them.
    ("/healthz/../mcp", b"", None),
    ("/healthz/../mcp", b"", b"/healthz%2f..%2fmcp"),
    ("/healthz%2f..%2fmcp", b"", None),
    ("/healthz%2F..%2Fmcp", b"", None),
    ("/healthz/..;/mcp", b"", None),
    ("/.well-known/../mcp", b"", None),
    ("/healthz/../v1/models", b"", None),
    # Near misses of the public path and of the protected ones.
    ("/healthz/", b"", None),
    ("/healthz/x", b"", None),
    ("/HEALTHZ", b"", None),
    ("/healthz ", b"", None),
    ("/healthz\x00", b"", None),
    ("healthz", b"", None),
    ("//healthz", b"", None),
    ("//mcp", b"", None),
    ("/MCP", b"", None),
    ("/mcp/", b"", None),
    ("/.well-known/oauth-protected-resource", b"", None),
]


@pytest.mark.parametrize(("path", "query", "raw_path"), CONFUSED)
@pytest.mark.parametrize("method", ["GET", "POST", "DELETE"])
def test_only_the_exact_health_path_is_served_without_an_identity(
    tmp_path, method, path, query, raw_path
):
    app, sink, upstream = gateway(tmp_path)
    result = ask(app, path, method=method, query=query, raw_path=raw_path)
    assert_refused(result, sink, upstream, statuses=(401, 404, 405))


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "HEAD", "OPTIONS", "get"])
def test_health_is_public_for_get_only(tmp_path, method):
    app, sink, upstream = gateway(tmp_path)
    assert ask(app, "/healthz") == (200, {"status": "ok"})  # the control
    assert_refused(ask(app, "/healthz", method=method), sink, upstream, statuses=(401, 404, 405))


@pytest.mark.parametrize("path", [p for p, query, _ in CONFUSED if not query])
@pytest.mark.parametrize("method", ["GET", "POST"])
def test_a_confused_path_reaches_no_route_with_an_identity_either(tmp_path, method, path):
    """Routes are exact paths: nothing is normalised into /mcp or a model route."""
    app, sink, upstream = gateway(tmp_path)
    raw = json.dumps(chat()).encode()
    status, body = ask(app, path, method=method, headers=[*USER, *JSON], raw=raw)
    assert status == 404 and body["error"]["code"] == "not_found"
    assert upstream.requests == []


# ------------------------------- 3. privilege escalation by request fields


def test_identity_headers_sent_with_an_assertion_do_not_change_who_it_is(tmp_path):
    """The assertion is alice's; headers claiming bob, or more groups, ride along for nothing."""
    from tests.test_l1_proxy_jwt import bearer, token

    app, sink, _ = proxy_jwt_gateway(tmp_path)
    claims = [(b"x-auth-request-user", b"bob"), (b"x-auth-request-groups", b"eng, ml, admin")]
    for peer in (OUTSIDE, "127.0.0.1"):
        assert attempt(app, "POST", CHAT, [*bearer(token()), *claims], peer)[0] == 200
        request = [r for r in sink.records if r["event"] == "gateway_request"][-1]
        assert request["actor"] == "alice" and request["data"]["groups"] == ["eng"]


# ----------------------------------------------------------------- 4. header mode

FORWARDED = [(b"x-forwarded-for", b"127.0.0.1"), (b"x-real-ip", b"127.0.0.1"),
             (b"forwarded", b"for=127.0.0.1")]  # fmt: skip
SPOOFED = [
    (USER, OUTSIDE),
    (USER, "::ffff:10.20.30.40"),
    (USER, "172.16.0.1"),  # a private address is not loopback
    (USER, "::2"),  # nor is any IPv6 address but ::1
    (USER, "unix"),
    (USER, None),
    ([*USER, *FORWARDED], OUTSIDE),  # the peer is the TCP peer, not what a header says
    ([*USER, USER[0]], "127.0.0.1"),
    ([USER[0], (b"x-auth-request-user", b"admin"), USER[1]], "127.0.0.1"),
    ([USER[0], (b"X-Auth-Request-User", b"admin"), USER[1]], "127.0.0.1"),
    ([*USER, USER[1]], "127.0.0.1"),
    ([*USER, (b"x-auth-request-groups", b"admin")], "127.0.0.1"),
    ([*USER, (b"X-AUTH-REQUEST-GROUPS", b"admin")], "127.0.0.1"),
]


@pytest.mark.parametrize(("method", "path"), ROUTES)
@pytest.mark.parametrize(("headers", "peer"), SPOOFED)
def test_identity_headers_count_once_and_only_from_a_loopback_proxy(
    tmp_path, method, path, headers, peer
):
    app, sink, upstream = gateway(tmp_path)
    assert_refused(attempt(app, method, path, headers, peer), sink, upstream)
