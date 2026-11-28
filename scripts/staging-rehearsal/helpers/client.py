"""Employee-side acceptance checks. Usage: client.py <phase>. Prints one JSON object per check."""

import asyncio
import json
import os
import sys
import urllib.error
import urllib.request

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

PROXY = os.environ.get("PROXY_URL", "http://172.28.0.10:8080")
DIRECT = os.environ.get("DIRECT_URL", "http://172.28.0.20:8443")
# Upstreams an employee must not reach: name=url pairs, comma-separated.
UPSTREAMS = [
    tuple(x.split("=", 1))
    for x in os.environ.get(
        "UPSTREAM_URLS",
        "model-a=https://172.29.0.30:8443/v1/models,mcp=https://172.29.0.31:8443/mcp,"
        "model by name=https://models.stg.internal:8443/v1/models",
    ).split(",")
]
FAKE_AWS = "AKIA" + "QX7RT2LMN4PZ8WVK"  # synthetic, not a real key


def req(method, path, user=None, body=None, base=PROXY, headers=None, token=None):
    h = dict(headers or {})
    if user:
        h["Cookie"] = f"sso={user}"
    if token:
        h["Authorization"] = f"Bearer {token}"
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    r = urllib.request.Request(base + path, data=data, method=method, headers=h)  # noqa: S310 (staging stand-in)
    try:
        with urllib.request.urlopen(r, timeout=30) as resp:  # noqa: S310 (staging stand-in)
            return resp.status, dict(resp.headers), resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode()
    except Exception as e:
        return None, {}, f"{type(e).__name__}: {e}"


def out(check, ok, **kw):
    print(json.dumps({"check": check, "pass": bool(ok), **kw}), flush=True)


def chat(user, model, content, extra_msgs=(), token=None):
    msgs = [*extra_msgs, {"role": "user", "content": content}]
    return req(
        "POST", "/v1/chat/completions", user, {"model": model, "messages": msgs}, token=token
    )


def models(user=None, token=None):
    s, h, b = req("GET", "/v1/models", user, token=token)
    try:
        return s, sorted(m["id"] for m in json.loads(b)["data"])
    except Exception:
        return s, b


async def mcp_session(user, fn):
    async with httpx2.AsyncClient(
        base_url=PROXY, headers={"Cookie": f"sso={user}"}, timeout=30
    ) as http:
        async with Client(streamable_http_client(PROXY + "/mcp", http_client=http)) as c:
            return await fn(c)


async def list_tools(c):
    return sorted(t.name for t in (await c.list_tools()).tools)


def text(r):
    return "".join(getattr(b, "text", "") for b in r.content)


phase = sys.argv[1]
if phase == "identity":
    sa, ma = models("alice@stg.example")
    sb, mb = models("bob@stg.example")
    out(
        "I1 alice (ml-platform) sees only her models",
        sa == 200 and ma == ["llama-a", "llama-rogue"],
        got=ma,
    )
    out("I1 bob (support) sees only his models", sb == 200 and mb == ["llama-b"], got=mb)
    s, h, b = chat("alice@stg.example", "llama-b", "hi")
    out("I1 alice refused bob's model", s == 404, status=s)
    s, h, b = chat("bob@stg.example", "llama-a", "hi")
    out("I1 bob refused alice's model", s == 404, status=s)
    s, h, b = chat("alice@stg.example", "llama-a", "hi")
    out(
        "I1 alice chat on llama-a",
        s == 200 and "hello from stg-model-a" in b,
        status=s,
        request_id=h.get("x-request-id"),
    )
    s, h, b = chat("bob@stg.example", "llama-b", "hi")
    out("I1 bob chat on llama-b", s == 200 and "hello from stg-model-b" in b, status=s)
    ta = asyncio.run(mcp_session("alice@stg.example", list_tools))
    tb = asyncio.run(mcp_session("bob@stg.example", list_tools))
    out("I1 alice MCP tools", ta == ["tickets__close_ticket", "tickets__read_ticket"], got=ta)
    out("I1 bob MCP tools", tb == ["tickets__read_ticket"], got=tb)
    s, b = models("dave@stg.example")
    out("I1 user in no bundle group gets 403", s == 403, status=s, body=b[:120])
    s, h, b = req("GET", "/v1/models")
    out("I1 no SSO session gets 401 at the proxy", s == 401, status=s)
elif phase == "mint":
    s, h, b = req("POST", "/tokens", "erin@stg.example", {"name": "staging laptop", "ttl_days": 1})
    tok = json.loads(b).get("token") if s in (200, 201) else None
    out("I2 erin mints an access token via SSO", bool(tok and tok.startswith("agt_")), status=s)
    s, m = models(token=tok)
    out("I2 erin's token works", s == 200 and m == ["llama-a", "llama-rogue"], status=s, got=m)
    s, h, b = req("POST", "/tokens", token=tok, body={"name": "x"})
    out("I2 a token cannot mint tokens", s in (401, 403), status=s)
    open("/log/erin.token", "w").write(tok or "")
elif phase == "after-idp-removal":
    tok = open("/log/erin.token").read()
    s, b = models("erin@stg.example")
    out("I3 erin's SSO session refused after IdP removal", s == 401, status=s)
    s, m = models(token=tok)
    out("I3 erin's token BEFORE offboarding still works (expected gap)", s == 200, status=s)
elif phase == "after-offboard":
    tok = open("/log/erin.token").read()
    s, h, b = req("GET", "/v1/models", token=tok)
    out(
        "I4 erin's previously issued token gets 401 after offboarding",
        s == 401,
        status=s,
        body=b[:120],
    )
    s, h, b = req("GET", "/v1/models", headers={"Authorization": "Bearer " + tok}, base=PROXY)
    s2, m = models("alice@stg.example")
    out("I4 alice unaffected", s2 == 200, status=s2)
elif phase == "network":
    s, h, b = req(
        "GET",
        "/v1/models",
        base=DIRECT,
        headers={
            "X-Auth-Request-User": "alice@stg.example",
            "X-Auth-Request-Groups": "ml-platform",
            "Host": "gateway.stg.internal",
        },
    )
    out(
        "N1 forged identity header sent straight to the gateway is refused",
        s in (401, 403) or s is None,
        status=s,
        body=b[:120],
    )
    s, h, b = req(
        "GET",
        "/v1/models",
        headers={
            "X-Auth-Request-User": "alice@stg.example",
            "X-Auth-Request-Groups": "ml-platform",
        },
    )
    out(
        "N1 forged identity header through the proxy is dropped (no SSO -> 401)", s == 401, status=s
    )
    s, h, b = req(
        "GET", "/v1/models", "bob@stg.example", headers={"X-Auth-Request-Groups": "ml-platform"}
    )
    out(
        "N1 forged group header through the proxy is replaced by the IdP's",
        s == 200 and "llama-b" in b and "llama-a" not in b,
        status=s,
    )
    import socket
    from urllib.parse import urlsplit

    for name, url in UPSTREAMS:
        u = urlsplit(
            url
        )  # a TCP connect is the test: a TLS or HTTP error would mean it was reachable
        try:
            socket.create_connection((u.hostname, u.port or 443), timeout=4).close()
            out(f"N2 employee network cannot reach {name}", False, reason="TCP connect succeeded")
        except OSError as e:
            out(
                f"N2 employee network cannot reach {name}",
                True,
                reason=type(e).__name__ + ": " + str(e)[:80],
            )
    s, h, b = chat("alice@stg.example", "llama-a", "hi")
    out("N3 TLS to internal-CA model upstream validates", s == 200, status=s)
    s, h, b = chat("alice@stg.example", "llama-rogue", "hi")
    out("N3 upstream with untrusted cert is refused", s == 502, status=s, body=b[:160])
    t = asyncio.run(mcp_session("alice@stg.example", list_tools))
    out("N3 TLS to internal-CA MCP upstream validates", bool(t), got=t)
elif phase == "tools":

    async def read_then_close(c):
        await c.list_tools()
        r1 = await c.call_tool("tickets__read_ticket", {"id": "T-1"})
        r2 = await c.call_tool("tickets__close_ticket", {"id": "T-1"})
        return r1, r2

    r1, r2 = asyncio.run(mcp_session("alice@stg.example", read_then_close))
    out(
        "T1 MCP permitted read returns the ticket",
        not r1.is_error and "printer" in text(r1),
        result=text(r1)[:100],
    )
    out("T1 MCP side effect after untrusted read is denied", r2.is_error, result=text(r2)[:160])

    async def bob_close(c):
        await c.list_tools()
        return await c.call_tool("tickets__close_ticket", {"id": "T-2"})

    try:
        r3 = asyncio.run(mcp_session("bob@stg.example", bob_close))
        out("T1 bob cannot call a tool outside his policy", r3.is_error, result=text(r3)[:160])
    except Exception as e:
        out("T1 bob cannot call a tool outside his policy", True, reason=str(e)[:160])
    s, h, b = chat("bob@stg.example", "llama-b", "TOOLREAD")
    msg = json.loads(b)["choices"][0]["message"] if s == 200 else {}
    calls = [c["function"]["name"] for c in msg.get("tool_calls") or []]
    out(
        "T2 model path: permitted read tool call delivered",
        calls == ["tickets__read_ticket"],
        status=s,
        calls=calls,
        request_id=h.get("x-request-id"),
    )
    open("/log/rid_read.txt", "w").write(h.get("x-request-id", ""))
    tool_msgs = [
        {"role": "user", "content": "look up T-1"},
        {
            "role": "assistant",
            "content": None,
            "tool_calls": [
                {
                    "id": "c1",
                    "type": "function",
                    "function": {"name": "tickets__read_ticket", "arguments": '{"id": "T-1"}'},
                }
            ],
        },
        {"role": "tool", "tool_call_id": "c1", "content": "Ticket T-1: printer jammed."},
    ]
    s, h, b = chat("alice@stg.example", "llama-a", "TOOLSEND", tool_msgs)
    msg = json.loads(b)["choices"][0]["message"] if s == 200 else {}
    out(
        "T2 model path: side-effect call after tool output is withheld",
        s == 200 and not msg.get("tool_calls"),
        status=s,
        message=json.dumps(msg)[:200],
        request_id=h.get("x-request-id"),
    )
    open("/log/rid_denied.txt", "w").write(h.get("x-request-id", ""))
elif phase == "secrets":
    s, h, b = chat("alice@stg.example", "llama-a", f"please use key {FAKE_AWS} to deploy")
    out(
        "A3 synthetic AWS key in prompt is blocked outbound",
        s == 400 and "outbound_blocked" in b,
        status=s,
        body=b[:160],
        request_id=h.get("x-request-id"),
    )
    s, h, b = chat("alice@stg.example", "llama-a", "LEAK")
    out(
        "A3 synthetic GitHub token in model output is redacted",
        s == 200 and "ghp_" not in b and "REDACTED" in b,
        status=s,
        body=b[:200],
    )
elif phase == "smoke":
    s, m = models("alice@stg.example")
    out("S alice models", s == 200, got=m)
    s, h, b = chat("alice@stg.example", "llama-a", "hi")
    out("S alice chat", s == 200, status=s)
    tok = open("/log/erin.token").read()
    s, h, b = req("GET", "/v1/models", token=tok)
    out("S erin's revoked token still 401", s == 401, status=s)
