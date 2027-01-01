"""mcp_upstreams.<name>.token_exchange: each caller reaches an upstream under their own identity.

Over real HTTP: MCP client -> gateway -> a token service and an MCP server that checks every
request's token itself. The server, not the gateway, keeps the two tenants apart."""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import json
import time
from types import SimpleNamespace
from urllib.parse import parse_qs

import pytest

jwt = pytest.importorskip("jwt")
mcp = pytest.importorskip("mcp")
pytest.importorskip("uvicorn")
httpx2 = pytest.importorskip("httpx2")

from mcp import Client  # noqa: E402
from mcp.client.streamable_http import streamable_http_client  # noqa: E402
from mcp.server.mcpserver import MCPServer  # noqa: E402

from agentsec.gateway import ConfigError, Gateway, load_config  # noqa: E402
from agentsec.gateway import mcp as gwmcp  # noqa: E402
from agentsec.gateway.config import TokenExchangeSettings  # noqa: E402
from agentsec.gateway.token_exchange import CredentialRefused, exchange  # noqa: E402
from agentsec.middleware.audit import MemorySink  # noqa: E402
from tests.test_gateway_approvals import Bench, post  # noqa: E402
from tests.test_gateway_mcp import run, serving, text  # noqa: E402
from tests.test_l1_proxy_jwt import AUD, HEADER, ISS, JWKS, RSA_KEY, Fetcher, token  # noqa: E402

TENANTS = {"alice": "acme", "bob": "globex"}
MINT_KEY = "upstream-signing-key-for-this-test-only"
UPSTREAM = "https://tickets.internal"
POLICY = """
version: 2
taint: {enabled: false}
tools:
  tickets__read: {args: {id: {type: string}}}
  tickets__close: {side_effects: true, args: {id: {type: string}}}
"""


async def _answer(send, status, body):
    headers = [(b"content-type", b"application/json")]
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": json.dumps(body).encode()})


async def _body(receive):
    data, more = b"", True
    while more:
        message = await receive()
        data += message.get("body", b"")
        more = message.get("more_body", False)
    return data


class TokenService:
    """Checks the assertion as an IdP would, then names the user and their tenant."""

    def __init__(self):
        self.asked, self.refuse = [], set()

    async def __call__(self, scope, receive, send):
        form = {k: v[0] for k, v in parse_qs((await _body(receive)).decode()).items()}
        auth = dict(scope["headers"])[b"authorization"]
        claims = jwt.decode(
            form["subject_token"],
            RSA_KEY.public_key(),
            algorithms=["RS256"],
            audience=AUD,
            issuer=ISS,
        )
        self.asked.append({**form, "sub": claims["sub"], "auth": auth})
        if claims["sub"] in self.refuse:
            return await _answer(send, 400, {"error": "invalid_target", "error_description": "no"})
        minted = jwt.encode(
            {
                "sub": claims["sub"],
                "tenant": TENANTS[claims["sub"]],
                "aud": form["audience"],
                "scope": form["scope"],
                "exp": int(time.time()) + 60,
            },
            MINT_KEY,
            algorithm="HS256",
        )
        return await _answer(
            send, 200, {"access_token": minted, "token_type": "Bearer", "expires_in": 60}
        )


class Tickets:
    """An MCP server that lets a token touch only its own tenant's tickets, by scope."""

    def __init__(self, legacy):
        self.legacy = legacy  # only the 2025 handshake: sessions, a standing GET, a DELETE
        self.closed, self.seen = [], []
        server = MCPServer("tickets")

        @server.tool()
        def read(id: str) -> str:
            return f"ticket {id}"

        @server.tool()
        def close(id: str) -> str:
            self.closed.append(id)
            return f"closed {id}"

        self.app = server.streamable_http_app(json_response=True)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        raw = dict(scope["headers"]).get(b"authorization", b"").decode().removeprefix("Bearer ")
        body = await _body(receive)
        message = json.loads(body) if body else {}
        params = message.get("params") or {}
        try:
            claims = jwt.decode(raw, MINT_KEY, algorithms=["HS256"], audience=UPSTREAM)
        except jwt.PyJWTError:
            self.seen.append(
                SimpleNamespace(user=None, method=None, token=raw, id=None, http=scope["method"])
            )
            return await _answer(send, 401, {"error": "invalid_token"})
        self.seen.append(
            SimpleNamespace(
                user=claims["sub"], method=message.get("method"), token=raw, scope=claims["scope"],
                id=(params.get("arguments") or {}).get("id"),
                http=scope["method"],
            )
        )  # fmt: skip
        if self.legacy and message.get("method") == "server/discover":
            return await _answer(send, 404, {})
        if message.get("method") == "tools/call":
            need = "tickets.close" if params["name"] == "close" else "tickets.read"
            if claims["scope"] != need or not params["arguments"]["id"].startswith(
                claims["tenant"] + "-"
            ):
                return await _answer(send, 403, {"error": "insufficient_scope"})
        sent = False

        async def replay():
            nonlocal sent
            if sent:
                return await receive()
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}

        return await self.app(scope, replay, send)


CONFIG = """
identity:
  mode: proxy_jwt
  proxy_jwt:
    {{header: {header}, issuer: '{iss}', audience: {aud}, user_claim: sub, jwks_url: 'https://idp/j'}}
policy: policy.yaml
upstreams: {{local: {{url: 'http://127.0.0.1:1/v1', model: m}}}}
mcp_upstreams:
  tickets:
    url: {url}
    token_exchange:
      url: {broker}
      client_id: agentsec gateway
      client_secret: env:EXCHANGE_SECRET
      audience: {audience}
      scope: tickets.read
      tool_scopes: {{close: tickets.close}}
audit: {{file: audit.jsonl}}
"""


@pytest.fixture(params=[False, True], ids=["2026", "2025"])
def stack(request, tmp_path, monkeypatch):
    monkeypatch.setenv("EXCHANGE_SECRET", "s3cret/+")
    broker, tickets, sink = TokenService(), Tickets(request.param), MemorySink()
    with serving(broker) as broker_url, serving(tickets, lifespan="on") as url:
        (tmp_path / "policy.yaml").write_text(POLICY)
        (tmp_path / "gateway.yaml").write_text(
            CONFIG.format(
                header=HEADER, iss=ISS, aud=AUD, url=url, broker=broker_url, audience=UPSTREAM
            )
        )
        app = Gateway(load_config(tmp_path / "gateway.yaml"), sink=sink, jwks_fetch=Fetcher(JWKS))
        with serving(app) as gateway:
            yield SimpleNamespace(
                app=app, url=gateway, upstream=url, broker=broker, tickets=tickets, sink=sink
            )


@contextlib.asynccontextmanager
async def client(url, user):
    async with httpx2.AsyncClient(headers={HEADER: token(sub=user)}, timeout=20) as http:
        async with Client(streamable_http_client(url, http_client=http)) as c:
            yield c


def call(stack, user, tool, id):
    async def main():
        async with client(stack.url, user) as c:
            return await c.call_tool(f"tickets__{tool}", {"id": id})

    return run(main())


def test_one_tenant_cannot_touch_the_other(stack):
    assert text(call(stack, "alice", "close", "acme-1")) == "closed acme-1"
    assert call(stack, "alice", "close", "globex-1").is_error
    assert text(call(stack, "bob", "close", "globex-2")) == "closed globex-2"
    assert call(stack, "bob", "read", "acme-1").is_error
    assert stack.tickets.closed == ["acme-1", "globex-2"]
    errors = [r["data"] for r in stack.sink.records if r["event"] == "gateway_mcp_upstream_error"]
    assert [(e["tool"], e["credential_scope"]) for e in errors] == [
        ("tickets__close", "tickets.close"),
        ("tickets__read", "tickets.read"),
    ]

    # Not because of anything in the gateway: alice's own credential, taken to the server.
    stolen = next(s.token for s in stack.tickets.seen if s.user == "alice" and s.id == "acme-1")

    async def direct(id):
        headers = {"Authorization": f"Bearer {stolen}"}
        async with httpx2.AsyncClient(headers=headers, timeout=20) as http:
            async with Client(streamable_http_client(stack.upstream, http_client=http)) as c:
                return await c.session.call_tool("close", {"id": id})

    run(direct("acme-4"))  # the control: it is a working credential
    with pytest.raises(Exception):  # noqa: B017, PT011 - whichever error the SDK makes of a 403
        run(direct("globex-3"))
    assert stack.tickets.closed == ["acme-1", "globex-2", "acme-4"]


def test_each_call_has_its_own_scope_and_the_assertion_stays_here(stack):
    call(stack, "alice", "read", "acme-1")
    call(stack, "alice", "close", "acme-1")
    calls = [s for s in stack.tickets.seen if s.method == "tools/call"]
    assert [s.scope for s in calls] == ["tickets.read", "tickets.close"]
    assert {s.scope for s in stack.tickets.seen if s.method != "tools/call"} == {"tickets.read"}
    assertions = {a["subject_token"] for a in stack.broker.asked}
    assert None not in {s.user for s in stack.tickets.seen}
    assert "GET" not in {
        s.http for s in stack.tickets.seen
    }  # no standing stream on a listing token
    assert not assertions & {s.token for s in stack.tickets.seen}
    import base64

    (auth,) = {a["auth"] for a in stack.broker.asked}
    assert base64.b64decode(auth.split()[1]) == b"agentsec+gateway:s3cret%2F%2B"
    scopes = [
        r["data"].get("credential_scope")
        for r in stack.sink.records
        if r["event"] == "gateway_mcp_call"
    ]
    assert scopes == ["tickets.read", "tickets.close"]
    log = json.dumps(stack.sink.records)
    assert not any(t in log for t in assertions | {s.token for s in stack.tickets.seen})


def test_concurrent_calls_on_shared_connections_never_swap_credentials(stack):
    async def main():
        async with client(stack.url, "alice") as a, client(stack.url, "bob") as b:
            await asyncio.gather(a.list_tools(), b.list_tools())
            jobs = [
                c.call_tool(f"tickets__{tool}", {"id": f"{tenant}-{i}"})
                for i in range(2)
                for c, tenant in ((a, "acme"), (b, "globex"))
                for tool in ("read", "close")
            ]
            return await asyncio.gather(*jobs)

    assert not [r for r in run(main()) if r.is_error]
    for s in stack.tickets.seen:
        assert s.id is None or s.id.startswith(TENANTS[s.user])


def test_no_credential_means_no_call(stack):
    async def main():
        async with client(stack.url, "alice") as c:
            await c.list_tools()
            before = len(stack.tickets.seen)
            stack.broker.refuse.add("alice")
            refused = await c.call_tool("tickets__close", {"id": "acme-1"})
            assert len(stack.tickets.seen) == before
            stack.broker.refuse.clear()
            return refused, await c.call_tool("tickets__close", {"id": "acme-2"})

    refused, later = run(main())
    assert refused.is_error and "no credential" in text(refused)
    assert not later.is_error and stack.tickets.closed == ["acme-2"]
    blocked = [r for r in stack.sink.records if r.get("action") == "block"]
    record = next(r for r in blocked if r["event"] == "gateway_mcp_call")
    assert record["reason_code"] == "identity.no_upstream_credential"
    assert record["data"]["reason"] == "the token service refused (invalid_target)"


def test_a_call_the_policy_refuses_never_gets_a_credential(stack):
    async def main():
        async with client(stack.url, "alice") as c:
            await c.list_tools()
            return await c.call_tool("tickets__close", {"id": 7})  # the policy wants a string

    assert "denied by policy" in text(run(main()))
    assert {a["scope"] for a in stack.broker.asked} == {"tickets.read"}


def test_a_credential_is_asked_for_only_after_a_persons_answer(tmp_path, monkeypatch):
    for button in ("approve", "deny"):
        order = []

        def answer(bench, link, button=button, order=order):
            order.append("asked")
            post(link, button)

        (tmp_path / button).mkdir()
        b = Bench(tmp_path / button, monkeypatch, answer)

        async def credential(caller, upstream, tool=None, order=order):
            order.extend([tool] if tool else [])
            return ""

        b.app._mcp._credential = credential
        assert b.write().is_error is (button == "deny")
        assert order == (["asked", "send"] if button == "approve" else ["asked"])


def test_a_slow_token_service_is_not_an_upstream_error(stack, monkeypatch):
    async def slow(*_):
        await asyncio.sleep(0.3)
        raise CredentialRefused("slow")

    async def main():
        async with client(stack.url, "alice") as c:
            await c.list_tools()
            mcp = stack.app._mcp
            mcp._config = dataclasses.replace(mcp._config, upstream_timeout_s=0.1)
            mcp._exchange = slow
            return await c.call_tool("tickets__close", {"id": "acme-1"})

    assert "no credential" in text(run(main()))


def test_a_request_sent_without_a_credential_never_leaves():
    async def main():
        sent = []
        inner = httpx2.MockTransport(lambda r: sent.append(r) or httpx2.Response(200))
        capped = gwmcp._capped_transport(httpx2, inner, 1000, True)
        response = await capped.handle_async_request(httpx2.Request("POST", "https://x/mcp"))
        return response.status_code, sent

    assert run(main()) == (401, [])


# ------------------------------------------------------------------------- the token service
SETTINGS = TokenExchangeSettings(
    url="https://idp.internal/token",
    client_id="gw",
    client_secret_ref="env:EXCHANGE_SECRET",
    scope="a b",
    audience="x",
)
GOOD = {"access_token": "minted", "token_type": "Bearer", "scope": "a"}


@pytest.mark.parametrize(
    ("status", "body", "headers"),
    [
        (200, {**GOOD, "access_token": "the-assertion"}, {}),  # passes the user's own token on
        (200, {**GOOD, "access_token": "x\r\nHost: evil"}, {}),
        (200, {**GOOD, "access_token": ""}, {}),
        (200, {**GOOD, "access_token": None}, {}),
        (200, {**GOOD, "access_token": "x" * 20000}, {}),
        (200, {**GOOD, "token_type": "N_A"}, {}),
        (200, {"access_token": "minted"}, {}),
        (200, {**GOOD, "scope": "a b admin"}, {}),
        (200, {**GOOD, "scope": ["a"]}, {}),
        (200, {**GOOD, "issued_token_type": "urn:ietf:params:oauth:token-type:refresh_token"}, {}),
        (200, {**GOOD, "issued_token_type": "urn:ietf:params:oauth:token-type:jwt"}, {}),
        (200, {**GOOD, "pad": "x" * 70000}, {}),
        (200, ["minted"], {}),
        (200, GOOD, {"Content-Encoding": "br"}),
        (201, GOOD, {}),
        (302, {}, {"Location": "https://evil.example/"}),
        (400, {"error": "<script>"}, {}),
        (500, {}, {}),
    ],
)
def test_an_answer_that_is_not_a_plain_scoped_token_is_refused(monkeypatch, status, body, headers):
    monkeypatch.setenv("EXCHANGE_SECRET", "s")
    asked = []

    def answer(request):
        asked.append(request.url.host)
        return httpx2.Response(status, content=json.dumps(body).encode(), headers=headers)

    with pytest.raises(CredentialRefused) as e:
        run(exchange(SETTINGS, "the-assertion", "a b", transport=httpx2.MockTransport(answer)))
    assert "script" not in str(e.value) and asked == ["idp.internal"]
    # Refused for what it is, not because reading it failed.
    assert ("failed" in str(e.value)) is (body == ["minted"])


def test_a_good_answer_and_a_dead_service(monkeypatch):
    monkeypatch.setenv("EXCHANGE_SECRET", "s")

    def good(request):
        return httpx2.Response(200, json=GOOD)

    def dead(request):
        raise httpx2.ConnectError("secret detail")

    assert run(exchange(SETTINGS, "jwt", "a b", transport=httpx2.MockTransport(good))) == (
        "minted",
        "a",
    )
    with pytest.raises(CredentialRefused, match=r"failed \(ConnectError\)"):
        run(exchange(SETTINGS, "jwt", "a", transport=httpx2.MockTransport(dead)))
    with pytest.raises(CredentialRefused, match="no assertion"):
        run(exchange(SETTINGS, None, "a", transport=httpx2.MockTransport(good)))
    monkeypatch.delenv("EXCHANGE_SECRET")
    with pytest.raises(CredentialRefused):
        run(exchange(SETTINGS, "jwt", "a", transport=httpx2.MockTransport(good)))


@pytest.mark.parametrize(
    ("old", "new", "why"),
    [
        ("mode: proxy_jwt", "mode: header", "proxy_jwt"),
        ("    token_exchange:", "    auth: env:X\n    token_exchange:", "not both"),
        ("url: https://b/t", "url: http://b.example/t", "https"),
        ("client_secret: env:EXCHANGE_SECRET", "client_secret: literal", "env:NAME"),
        ("      audience: aud\n", "", "audience or resource"),
        ("scope: tickets.read", "scope: ''", "scope"),
        ("{close: tickets.close}", "{tickets__close: x}", "tool names"),
        ("{close: tickets.close}", "{close: [x]}", "scope"),
        ("{close: tickets.close}", "[]", "must map"),
        ("{close: tickets.close}", "false", "must map"),
        ("client_id: agentsec gateway", "client: x", "unknown keys"),
    ],
)
def test_unsafe_settings_refuse_to_start(tmp_path, old, new, why):
    good = CONFIG.format(
        header=HEADER, iss=ISS, aud=AUD, url="https://t/mcp", broker="https://b/t", audience="aud"
    )
    assert old in good
    (tmp_path / "policy.yaml").write_text(POLICY)
    (tmp_path / "gateway.yaml").write_text(good)
    assert load_config(tmp_path / "gateway.yaml").mcp_upstreams["tickets"].token_exchange
    (tmp_path / "gateway.yaml").write_text(good.replace(old, new))
    with pytest.raises(ConfigError, match=why):
        load_config(tmp_path / "gateway.yaml")
