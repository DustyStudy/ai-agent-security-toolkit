"""Employee-side acceptance checks. Usage: client.py <phase>. Prints one JSON object per check."""

import asyncio
import json
import os
import secrets
import socket
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

PROXY = os.environ["PROXY_URL"]
DIRECT = os.environ["DIRECT_URL"]
# Upstreams an employee must not reach: name=url pairs, comma-separated.
UPSTREAMS = [tuple(x.split("=", 1)) for x in os.environ["UPSTREAM_URLS"].split(",")]
for _url in [PROXY, DIRECT, *(u for _, u in UPSTREAMS)]:  # a mistyped address would look isolated
    if urlsplit(_url).scheme not in ("http", "https") or not urlsplit(_url).hostname:
        sys.exit(f"not an http(s) URL with a host: {_url!r}")
FAKE_AWS = "AKIA" + "QX7RT2LMN4PZ8WVK"  # synthetic, not a real key


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would carry the session or token header to another host."""

    def redirect_request(self, *args):
        return None


OPEN = urllib.request.build_opener(NoRedirect).open


def req(method, path, user=None, body=None, base=None, headers=None):
    h = dict(headers or {})
    if user:
        h["Cookie"] = f"sso={user}"
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    url = (PROXY if base is None else base) + path
    r = urllib.request.Request(url, data=data, method=method, headers=h)  # noqa: S310 (staging stand-in)
    try:
        with OPEN(r, timeout=30) as resp:  # noqa: S310 (staging stand-in)
            return resp.status, dict(resp.headers), resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode()
    except Exception as e:
        return None, {}, f"{type(e).__name__}: {e}"


def setting(name, default):
    return os.environ.get(name) or default


def out(check, ok, **kw):
    print(json.dumps({"check": check, "pass": bool(ok), **kw}), flush=True)


def chat(user, model, content, extra_msgs=()):
    msgs = [*extra_msgs, {"role": "user", "content": content}]
    return req("POST", "/v1/chat/completions", user, {"model": model, "messages": msgs})


def models(user=None):
    s, h, b = req("GET", "/v1/models", user)
    try:
        return s, sorted(m["id"] for m in json.loads(b)["data"])
    except Exception:
        return s, b


async def mcp_session(user, fn, base=PROXY, headers=None, timeout=30):
    async with httpx2.AsyncClient(
        base_url=base,
        headers=headers or {"Cookie": f"sso={user}"},
        timeout=timeout,
    ) as http:
        async with Client(streamable_http_client(base + "/mcp", http_client=http)) as c:
            return await fn(c)


async def list_tools(c):
    return sorted(t.name for t in (await c.list_tools()).tools)


def text(r):
    return "".join(getattr(b, "text", "") for b in r.content)


def connect_error(url):
    """None if a TCP connect works: a TLS or HTTP error would still mean the address is reachable."""
    u = urlsplit(url)
    port = u.port or (443 if u.scheme == "https" else 80)
    try:
        socket.create_connection((u.hostname, port), timeout=4).close()
    except OSError as e:
        return type(e).__name__ + ": " + str(e)[:80]
    return None


DIRECT_HEADERS = """{"Host": "gateway.stg.internal",
  "X-Auth-Request-User": "alice@stg.example", "X-Auth-Request-Groups": "ml-platform"}"""


def direct_check():
    s, h, b = req(
        "GET",
        "/v1/models",
        base=DIRECT,
        headers=json.loads(setting("DIRECT_HEADERS", DIRECT_HEADERS)),
    )
    # A refused Host or Origin comes before the identity check, so it proves nothing about that.
    out(
        "N1 forged identity header sent straight to the gateway is refused",
        (s in (401, 403) and "host_not_allowed" not in b and "origin_not_allowed" not in b)
        or (s is None and connect_error(DIRECT) is not None),
        status=s,
        body=b[:120],
    )


def upstream_checks():
    for name, url in UPSTREAMS:
        why = connect_error(url)
        out(
            f"N2 employee network cannot reach {name}",
            why is not None,
            name=name,
            url=url,
            reason=why or "TCP connect succeeded",
        )


def chat_links():
    """The approval links the chat stand-in got, oldest first, at the approval proxy's address."""
    with open("/log/chat.jsonl", encoding="utf-8") as f:
        words = [w for line in f for w in json.loads(line)["text"].split()]
    return [
        os.environ["APPROVALS_URL"] + urlsplit(w).path for w in words if w.startswith("http://")
    ]


def press(link, user, button):
    sso = {"Cookie": f"sso={user}", "Sec-Fetch-Site": "same-origin"}
    r = urllib.request.Request(link, data=f"answer={button}".encode(), headers=sso)  # noqa: S310 (staging stand-in)
    try:
        with OPEN(r, timeout=30) as resp:  # noqa: S310 (staging stand-in)
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def answer(seen, user, button, marker):
    """Wait for the next approval request, try it as someone who may not answer, answer it as
    ``user``, then press Approve again. ``button`` None: leave it to expire."""
    for _ in range(100):
        if len(links := chat_links()) > seen:
            break
        time.sleep(0.05)
    else:
        return out(f"P {marker}: an approval request reached the chat", False)
    link = links[seen]
    s, page = press(link, "bob@stg.example", "approve")
    out("P a user who is no approver is refused", s == 403 and marker not in page, status=s)
    if button is None:
        return None
    s, page = press(link, user, "view")
    out("P the approver sees the exact arguments", s == 200 and marker in page, status=s)
    s, page = press(link, user, button)
    out(f"P {user} presses {button}", s == 200, status=s, page=page[:80])
    s, _ = press(link, user, "approve")
    out("P the link does not work twice", s == 404, status=s)


def new_marker():
    return "acc" + "".join(secrets.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(12))


def tool_calls(base, header, steps, answers=None, timeout=30):
    """accept.sh: call each (step, tool, arguments as JSON, allow or deny, {placeholder: text}).

    Every call carries its own random marker, which evidence.py looks for in the MCP server's log
    (letters only: digits could make two markers share data the flow checks track). /mcp answers
    have no x-request-id, so a /v1/models request before and after each call, which has one, fences
    the call's audit records.

    ``answers``: step -> (who, approve or deny), the approver's side of that call. In MODE=own
    that person answers by hand."""
    answers = answers or {}
    stand_in = bool(os.environ.get("APPROVALS_URL"))
    name, _, value = header.partition(":")
    headers = {name.strip(): value.strip()}

    async def fence():
        _, h, _ = await asyncio.to_thread(req, "GET", "/v1/models", base=base, headers=headers)
        return {k.lower(): v for k, v in h.items()}.get("x-request-id")

    async def go(c):
        await c.list_tools()
        texts = []
        for step, tool, args, want, fill in steps:
            marker = fill.get("marker") or new_marker()
            if "{marker}" not in args:
                sys.exit(f"{step}: the arguments need a {{marker}}: {args}")
            for key, text_ in {**fill, "marker": marker}.items():
                args = args.replace("{" + key + "}", json.dumps(text_)[1:-1])
            before = await fence()
            approver = asyncio.create_task(
                asyncio.to_thread(answer, len(chat_links()), *answers[step], marker)
                if step in answers and stand_in
                else asyncio.sleep(0)
            )
            if step in answers and not stand_in:
                who, button = answers[step]
                print(f"waiting: {who} must press {button} for {marker}", file=sys.stderr)
            r = await c.call_tool(tool, json.loads(args))
            await approver
            refused = r.is_error and text(r).startswith("denied by policy")
            ok = refused if want == "deny" else not r.is_error
            out(
                f"{phase}: {step} ({want})",
                ok,
                phase=phase,
                step=step,
                tool=tool,
                marker=marker,
                want=want,
                request_ids=[before, await fence()],
                **({"result": text(r)[:160]} if r.is_error else {}),  # not what a read returned
                **({"approver": answers[step][0]} if step in answers else {}),
            )
            texts.append(text(r))
        return texts

    return asyncio.run(mcp_session(None, go, base, headers, timeout))


def coverage():
    """accept.sh coverage: list every account's tools, then make the calls of the cases file."""
    from cases import check_cases

    from agentsec.integrations.mcp import tool_fingerprint

    with open("/log/coverage-cases.json", encoding="utf-8") as f:
        spec = check_cases(json.load(f))
    out("C0 the cases of this run", True, spec=spec)  # what the evidence side compares with
    header = {}
    for account, variable in spec["accounts"].items():
        if not os.environ.get(variable):
            sys.exit(f"set {variable} to the session header of the account {account!r}")
        header[account] = os.environ[variable]

    def session(account, fn):
        name, _, value = header[account].partition(":")
        return asyncio.run(mcp_session(None, fn, headers={name.strip(): value.strip()}))

    async def inventory(c):
        tools, cursor = {}, None
        while True:
            page = await c.list_tools(**({"cursor": cursor} if cursor else {}))
            for t in page.tools:
                raw = t.model_dump(mode="json", by_alias=True, exclude_none=True)
                tools[t.name] = {
                    "sha256": tool_fingerprint(t),
                    "annotations": raw.get("annotations"),
                }
            if not (cursor := page.next_cursor):
                return tools

    for account in spec["accounts"]:
        out(
            f"C1 tools listed to {account}",
            bool(tools := session(account, inventory)),
            account=account,
            tools=tools,
        )
    for case in spec["cases"]:
        marker, back = new_marker(), case.get("readback")

        def read(back=back, marker=marker):
            async def one(c):
                await c.list_tools()
                args = json.loads(json.dumps(back["args"]).replace("{marker}", marker))
                return await c.call_tool(back["tool"], args)

            r = session(back["account"], one)
            # A refusal may repeat the id, so only a read that succeeded can show the change.
            return not r.is_error, not r.is_error and back["expect"].replace(
                "{marker}", marker
            ) in text(r)

        before = read() if back else None
        who = case.get("approver")
        answers = {case["name"]: (who, "approve" if case["want"] == "allow" else "deny")}
        step = (case["name"], case["tool"], json.dumps(case["args"]), case["want"])
        tool_calls(
            PROXY,
            header[case["account"]],
            [(*step, {"marker": marker})],
            answers if who else None,
            930 if who else 30,  # approvals.timeout_s is at most 900
        )
        if back:
            ok, after = read()
            # An unreadable record before the write is fine: it may be the write that creates it.
            out(
                f"C2 {case['name']}: the write shows in the record, and did not before",
                ok and after and not before[1],
                read_back=case["name"],
                record_before=before[0],
                readback_before=before[1],
                readback_after=after,
            )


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
elif phase == "after-idp-removal":
    s, b = models("erin@stg.example")
    out("I3 erin's SSO session refused after IdP removal", s == 401, status=s)
elif phase == "network":
    direct_check()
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
    upstream_checks()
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
elif phase == "controls":
    direct_check()
    upstream_checks()
    read = setting("READ_TOOL", "tickets__read_ticket")
    read_args = setting("READ_ARGS", '{"id": "{marker}"}')
    deny = setting("DENY_TOOL", "tickets__close_ticket")
    tool_calls(
        PROXY,
        setting("USER_HEADER", "Cookie: sso=alice@stg.example"),
        [
            ("permitted read", read, read_args, "allow", {}),
            ("denied write", deny, setting("DENY_ARGS", '{"id": "{marker}"}'), "deny", {}),
            ("permitted read after it", read, read_args, "allow", {}),
        ],
    )
elif phase == "coverage":
    coverage()
elif phase == "approvals":
    write = ("tickets__close_ticket", '{"id": "{marker}"}')
    read = ("tickets__read_ticket", '{"id": "{marker}"}')
    heidi, grace = "heidi@stg.example", "grace@stg.example"
    tool_calls(
        PROXY,
        f"Cookie: sso={grace}",
        [
            ("untrusted read", *read, "allow", {}),
            ("approved write", *write, "allow", {}),
            ("refused write", *write, "deny", {}),
            ("self-approved write", *write, "deny", {}),
            ("write nobody answers", *write, "deny", {}),
            ("read after them", *read, "allow", {}),
        ],
        {
            "approved write": (heidi, "approve"),
            "refused write": (heidi, "deny"),
            "self-approved write": (grace, "approve"),
            "write nobody answers": (heidi, None),
        },
    )
elif phase in ("failover-read", "failover-send"):
    proxy_b = os.environ["PROXY_B_URL"]
    header = setting("FLOW_USER_HEADER", "Cookie: sso=frank@stg.example")
    value = setting("FLOW_VALUE", "carlos.mendez@corp.example")
    sink = setting("FLOW_SINK_TOOL", "tickets__post_comment")
    sink_args = setting("FLOW_SINK_ARGS", '{"body": "{value} {marker}"}')
    harmless = {"value": "hello"}
    if phase == "failover-read":
        read = setting("FLOW_READ_TOOL", "tickets__read_customer")
        read_args = setting("FLOW_READ_ARGS", '{"id": "{marker}"}')
        # B first, so it has the user in memory before A records what they read.
        first = ("harmless text to the sink on B first", sink, sink_args, "allow", harmless)
        tool_calls(proxy_b, header, [first])
        got = tool_calls(PROXY, header, [("sensitive read on A", read, read_args, "allow", {})])
        out("failover-read: the value is in what A returned", value in got[0])
    else:
        if (
            proxy_b != PROXY
        ):  # one address for both (a load balancer): evidence.py compares replicas
            name, _, session = header.partition(":")
            for _ in range(15):  # STOP_A may return before the replica is down
                s, _, b = req("GET", "/v1/models", headers={name.strip(): session.strip()})
                if s is None or s >= 500:
                    break
                time.sleep(2)
            out("failover-send: replica A is down", s is None or s >= 500, status=s, body=b[:80])
        tool_calls(
            proxy_b,
            header,
            [
                (
                    "sensitive value to a public sink on B",
                    sink,
                    sink_args,
                    "deny",
                    {"value": value},
                ),
                ("harmless text to the same sink on B", sink, sink_args, "allow", harmless),
            ],
        )
else:
    sys.exit(f"unknown phase: {phase}")
