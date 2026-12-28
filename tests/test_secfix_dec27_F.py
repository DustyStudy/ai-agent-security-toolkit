"""Gateway fixes of Dec 27: CL+TE requests, data-flow records under a state store, and the
/mcp call budget of a user who was idle."""

from __future__ import annotations

import asyncio
import dataclasses
import json
import socket
import threading
from typing import Any

import pytest

uvicorn = pytest.importorskip("uvicorn")

from agentsec.gateway import header_timeout_protocol  # noqa: E402
from tests.test_gateway import USER, call, gateway  # noqa: E402

# ------------------------------------------------------------------------ r1-F1: CL+TE

SMUGGLED = b"GET /v1/models HTTP/1.1\r\nHost: localhost\r\nX-Auth-Request-User: admin\r\n\r\n"
IDENTITY = b"X-Auth-Request-User: alice\r\nX-Auth-Request-Groups: eng\r\n"


@pytest.fixture
def live(tmp_path):
    app, sink = gateway(tmp_path)
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    config = uvicorn.Config(
        app, http=header_timeout_protocol(10), ws="none", lifespan="off", log_level="error"
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    while not server.started:
        thread.join(0.05)
    try:
        yield sock.getsockname()[1], sink
    finally:
        server.should_exit = server.force_exit = True
        thread.join(10)


def exchange(port, raw):
    """Everything the server answers to ``raw`` until it closes, or is quiet for a second."""
    out = b""
    with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
        sock.sendall(raw)
        sock.settimeout(1)
        while True:
            try:
                chunk = sock.recv(65536)
            except TimeoutError:
                return out, False
            if not chunk:
                return out, True
            out += chunk


@pytest.mark.parametrize("target", ["POST /v1/nothing", "GET /healthz", "POST /mcp"])
@pytest.mark.parametrize(
    "te",
    [
        b"Transfer-Encoding: chunked",
        b"tRANSFER-eNCODING: ChunkeD",
        b"Transfer-Encoding:\r\n chunked",  # a folded value
        b"Transfer-Encoding:\tchunked",
    ],
)
def test_a_request_with_both_framings_ends_the_connection(live, target, te):
    port, sink = live
    body = b"0\r\n\r\n" + SMUGGLED
    head = b"%s HTTP/1.1\r\nHost: localhost\r\n" % target.encode() + IDENTITY
    for pair in ([te, b"Content-Length: %d" % len(body)], [b"content-length: %d" % len(body), te]):
        out, closed = exchange(port, head + b"\r\n".join(pair) + b"\r\n\r\n" + body)
        assert out.startswith(b"HTTP/1.1 400 ") and b"ambiguous_framing" in out
        assert out.count(b"HTTP/1.1") == 1 and closed  # the smuggled request is never read
    assert not any(r.get("actor") == "admin" for r in sink.records)


def test_plain_framings_keep_the_connection(live):
    port, _ = live
    head = b"POST /v1/nothing HTTP/1.1\r\nHost: localhost\r\n" + IDENTITY
    raw = (
        head + b"Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n"
        + head + b"Content-Length: 2\r\n\r\n{}"
        + b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n"
    )  # fmt: skip
    out, closed = exchange(port, raw)
    assert out.count(b"HTTP/1.1 404") == 2 and out.count(b"HTTP/1.1 200") == 1 and not closed


def test_both_framings_are_refused_without_identity_and_on_the_admin_listener(tmp_path):
    app, sink = gateway(tmp_path)
    both = [(b"Transfer-Encoding", b"chunked"), (b"content-length", b"5")]
    for target, headers in ((app, both), (app, [*USER, *both]), (app.admin, both)):
        answer = {}
        status, body = call(
            target, path="/healthz", method="GET", headers=headers, response_headers=answer
        )
        assert (status, body["error"]["code"]) == (400, "ambiguous_framing")
        assert answer[b"connection"] == b"close"
    assert [r["data"]["code"] for r in sink.records if r["event"] == "gateway_rejected"] == [
        "ambiguous_framing"
    ] * 3


# ------------------------------------------------ r1-F2, r1-F3: idle users on /mcp

pytest.importorskip("mcp")

from mcp.server.mcpserver import MCPServer  # noqa: E402

from agentsec.flow.check import ValueLabels  # noqa: E402
from agentsec.gateway import mcp as gwmcp  # noqa: E402
from agentsec.sandbox.policy import Policy  # noqa: E402
from agentsec.state import open_store  # noqa: E402
from tests.test_gateway_mcp import Upstreams, ctx, direct, docs_server, mail_server  # noqa: E402
from tests.test_gateway_mcp import call as tool_call  # noqa: E402
from tests.test_gateway_mcp import run as run_async  # noqa: E402
from tests.test_gateway_mcp import text as result_text  # noqa: E402

ASK = "account 4471 9023 5518 carlos.mendez@corp.example"  # docs__search returns it back
SINK = {"public_sink": True, "args": {"to": {"type": "string"}}}


def policy(search, mail=SINK, **top):
    search = {"args": {"q": {"type": "string"}}, **search}
    return Policy.from_dict(
        {"version": 1, "tools": {"docs__search": search, "mail__send": mail}, **top}
    )


SENSITIVE = policy({"returns_sensitive": True}, dataflow={"action": "deny"})
DLP_RESULTS = policy(
    {}, {**SINK, "side_effects": True}, dataflow={"action": "deny", "dlp_results": True},
    taint={"enabled": False},
)  # fmt: skip
UNTRUSTED_VALUES = policy(
    {"returns_untrusted": True}, flow={"value_labels": True, "action": "deny"}
)


class Idle:
    """An McpGateway with a clock to move, driven through its handlers."""

    def __init__(self, tmp_path, stored, rules):
        self.ups = Upstreams(docs=docs_server(), mail=mail_server())
        self.gw, self.cfg = direct(tmp_path, self.ups)
        if stored:
            self.gw._store = open_store(f"sqlite:///{(tmp_path / 's.db').as_posix()}", "t")
        self.now, self.rules = 0.0, rules
        self.gw._clock = lambda: self.now

    def pass_idle_time(self):
        self.now += 10 * self.gw._config.mcp_session_idle_s
        self.gw._sweep()

    async def use(self, name, user="alice", **arguments):
        await self.gw._list_tools(ctx(self.cfg, self.rules, user=user), None)
        c = ctx(self.cfg, self.rules, user=user)
        result = await self.gw._call_tool(c, tool_call(name, **arguments))
        return "denied" if result.is_error else "ok", result_text(result)


@pytest.mark.parametrize("stored", [False, True])
@pytest.mark.parametrize(
    ("rules", "asked", "sent"),
    [
        (SENSITIVE, ASK, "hi carlos.mendez@corp.example"),
        (UNTRUSTED_VALUES, ASK, "hi carlos.mendez@corp.example"),
        (DLP_RESULTS, "ssn 219-09-" + "9998", "219-09-" + "9998"),
    ],
    ids=["sensitive", "untrusted-values", "dlp-results"],
)
@pytest.mark.parametrize("how", ["idle", "capacity"])
def test_a_store_never_makes_the_gateway_forget_what_was_read(
    tmp_path, monkeypatch, stored, rules, asked, sent, how
):
    g = Idle(tmp_path, stored, rules)

    async def main():
        assert (await g.use("docs__search", q=asked))[0] == "ok"
        before = await g.use("mail__send", to=sent)
        if how == "idle":
            g.pass_idle_time()
        else:
            monkeypatch.setattr(gwmcp, "MAX_STATES", 0)
            g.gw._sweep()
        after = await g.use("mail__send", to=sent)
        return before, after, await g.use("mail__send", to="hello there")

    before, after, clean = run_async(main())
    assert before[0] == after[0] == "denied", (before, after)
    assert clean[0] == "ok"
    assert g.ups.servers["mail"].sent == ["hello there"]


@pytest.mark.parametrize("how", ["sensitive", "dlp_sensitive", "overflow", "label", "label_over"])
def test_every_data_flow_record_keeps_the_state(tmp_path, how):
    g = Idle(tmp_path, True, UNTRUSTED_VALUES)
    _, state, _ = g.gw._caller(ctx(g.cfg, g.rules))
    s = state.session
    s.mark_untrusted("mcp:docs__search")
    g.gw._save_taint(state)
    if how == "overflow":
        s.sensitive_overflow = True
    elif how.startswith("label"):
        s.flow = ValueLabels(0 if how == "label_over" else None)
        s.flow.record("docs__search", ASK)
    else:
        getattr(s, how).add(b"x")
    g.pass_idle_time()
    assert g.gw._states["alice"] is state


def test_stored_taint_without_records_is_still_evicted(tmp_path):
    """Value labels that recorded nothing (created by any guard check) keep no state."""
    g = Idle(tmp_path, True, UNTRUSTED_VALUES)

    async def main():
        await g.use("mail__send", to="hello")

    run_async(main())
    assert g.gw._states["alice"].session.flow is not None
    g.pass_idle_time()
    assert "alice" not in g.gw._states


@pytest.mark.parametrize(
    ("stored", "rules"),
    [(True, SENSITIVE), (True, UNTRUSTED_VALUES), (False, SENSITIVE), (False, policy({}))],
    ids=["store-sensitive", "store-labels", "sensitive", "taint-only"],
)
def test_kept_states_do_not_lock_out_the_other_users(tmp_path, monkeypatch, stored, rules):
    """handle() sweeps before each request: a listing must last until the call after it."""
    g = Idle(tmp_path, stored, rules)
    monkeypatch.setattr(gwmcp, "MAX_STATES", 3)
    kept = {f"user{i}" for i in range(5)}

    async def request(user, handler, params):
        g.now += 1
        g.gw._sweep()
        return await handler(ctx(g.cfg, rules, user=user), params)

    async def main():
        for user in sorted(kept):
            assert (await g.use("docs__search", user, q=ASK))[0] == "ok"
        for user in ("bob", "carol", "dave"):  # as many clean users as there is room for
            await request(user, g.gw._list_tools, None)
        for user in ("bob", "carol", "dave"):
            sent = await request(user, g.gw._call_tool, tool_call("mail__send", to="hello"))
            assert not sent.is_error, result_text(sent)

    run_async(main())
    assert kept <= set(g.gw._states)


def test_a_state_with_a_call_in_flight_is_not_evicted(tmp_path, monkeypatch):
    """What the call returns is recorded on that state: evicted, the record would be lost."""
    g = Idle(tmp_path, True, SENSITIVE)
    monkeypatch.setattr(gwmcp, "MAX_STATES", 0)
    real = g.gw._call_tool_for

    async def slow(*args):
        g.pass_idle_time()
        return await real(*args)

    async def main():
        await g.use("mail__send", to="hello")
        monkeypatch.setattr(g.gw, "_call_tool_for", slow)
        assert (await g.use("docs__search", q=ASK))[0] == "ok"
        monkeypatch.setattr(g.gw, "_call_tool_for", real)
        g.gw._sweep()
        return await g.use("mail__send", to=ASK)

    assert run_async(main())[0] == "denied"
    assert g.gw._states["alice"].busy == 0


@pytest.mark.parametrize("stored", [False, True])
@pytest.mark.parametrize("budget", ["max_calls", "max_total_calls"])
def test_the_call_budget_starts_again_after_the_idle_time(tmp_path, stored, budget):
    search = {"returns_sensitive": True, **({"max_calls": 2} if budget == "max_calls" else {})}
    top = {"max_total_calls": 2} if budget == "max_total_calls" else {}
    g = Idle(tmp_path, stored, policy(search, dataflow={"action": "deny"}, **top))

    async def main():
        first = [(await g.use("docs__search", q=ASK))[0] for _ in range(3)]
        g.now += g.gw._config.mcp_session_idle_s  # not past the limit yet
        g.gw._sweep()
        still = await g.use("docs__search", q=ASK)
        session = g.gw._states["alice"].session
        times, sources = list(session.call_times), list(session.taint_sources)
        g.pass_idle_time()
        assert list(session.call_times) == times and session.taint_sources == sources
        assert session.tainted and session.sensitive
        return first, still, await g.use("docs__search", q=ASK), await g.use("mail__send", to=ASK)

    first, still, again, leak = run_async(main())
    assert first == ["ok", "ok", "denied"] and still[0] == "denied"
    assert again[0] == "ok"
    assert leak[0] == "denied" and "sensitive data" in leak[1]


@pytest.mark.parametrize("stored", [False, True])
@pytest.mark.parametrize("slow", ["_call_tool_for", "_list_tools_for", "failing"])
@pytest.mark.parametrize("budget", ["max_calls", "max_total_calls"])
def test_a_request_longer_than_the_idle_time_does_not_restart_the_budget(
    tmp_path, monkeypatch, stored, slow, budget
):
    """F2-1: the user is idle from the end of a request, not from its start."""
    search = {"returns_sensitive": True, **({"max_calls": 2} if budget == "max_calls" else {})}
    top = {"max_total_calls": 2} if budget == "max_total_calls" else {}
    g = Idle(tmp_path, stored, policy(search, dataflow={"action": "deny"}, **top))
    name = "_call_tool_for" if slow == "failing" else slow
    real = getattr(g.gw, name)

    async def takes_long(*args):
        result = await real(*args)
        g.now += 10 * g.gw._config.mcp_session_idle_s
        if slow == "failing":
            raise RuntimeError("broken after the upstream ran it")
        return result

    async def next_request(handler, *args):
        g.gw._sweep()
        return await handler(ctx(g.cfg, g.rules), *args)

    async def back_to_back():
        await next_request(g.gw._list_tools, None)
        try:
            r = await next_request(g.gw._call_tool, tool_call("docs__search", q=ASK))
        except RuntimeError:
            return "ok"
        return "denied" if r.is_error else "ok"

    async def main():
        monkeypatch.setattr(g.gw, name, takes_long)
        first = [await back_to_back() for _ in range(2)]
        monkeypatch.setattr(g.gw, name, real)
        return [*first, await back_to_back()]

    assert run_async(main()) == ["ok", "ok", "denied"]


def test_the_budget_does_not_restart_beside_a_call_in_flight(tmp_path):
    g = Idle(tmp_path, False, policy({}, max_total_calls=2))
    _, state, _ = g.gw._caller(ctx(g.cfg, g.rules))
    state.session.total_calls = 2
    with state.serving(g.gw._clock):
        g.pass_idle_time()
        g.gw._caller(ctx(g.cfg, g.rules))
        assert state.session.total_calls == 2
    g.now += g.gw._config.mcp_session_idle_s + 1  # no sweep: the reset does not wait for one
    g.gw._caller(ctx(g.cfg, g.rules))
    assert state.session.total_calls == 0


@pytest.mark.parametrize("stored", [False, True])
def test_a_sweep_looks_at_an_idle_kept_state_once(tmp_path, monkeypatch, stored):
    """F2-2: kept states last until a restart, so they must cost later sweeps nothing."""
    g = Idle(tmp_path, stored, UNTRUSTED_VALUES)
    closed = []
    real = gwmcp._State.close
    monkeypatch.setattr(gwmcp._State, "close", lambda self: closed.append(self.user) or real(self))

    async def main():
        assert (await g.use("docs__search", q=ASK))[0] == "ok"
        state = g.gw._states["alice"]
        for _ in range(2):  # a new request makes it a state to look at again
            closed.clear()
            g.gw._sweep()
            assert not closed and state.connections
            g.pass_idle_time()
            g.gw._sweep()
            assert closed == ["alice"] and not state.connections
            assert (await g.use("mail__send", to=ASK))[0] == "denied"

    run_async(main())


def test_requests_in_the_same_second_share_one_sweep(tmp_path, monkeypatch):
    g = Idle(tmp_path, False, SENSITIVE)
    sweeps, sent = [], []
    monkeypatch.setattr(g.gw, "_sweep", lambda: sweeps.append(g.now))
    caller = ctx(g.cfg, g.rules).request.scope[gwmcp.SCOPE_KEY]

    async def send(message):
        sent.append(message)

    async def main():
        g.gw._running = asyncio.get_running_loop().create_future()
        g.gw._running.set_result(None)
        for now in (0.0, 0.1, 0.9, 1.0, 1.5, 7.0):
            g.now = now
            await g.gw.handle({"method": "GET", "headers": []}, None, send, caller)

    run_async(main())
    assert sweeps == [0.0, 1.0, 7.0]
    assert [m["status"] for m in sent if "status" in m] == [405] * 6


def test_an_unreadable_result_refuses_sinks_until_a_restart(tmp_path):
    """F2-3, the limit docs/GATEWAY.md names: dropping the overflow when the user idles would
    let through what the unreadable result held."""
    g = Idle(tmp_path, True, UNTRUSTED_VALUES)

    async def main():
        assert (await g.use("docs__search", q="agenda"))[0] == "ok"
        g.gw._states["alice"].session.flow.record("docs__search", "see %" + "25" * 12 + "41")
        g.pass_idle_time()
        return await g.use("mail__send", to="lunch at noon")

    answer, why = run_async(main())
    assert answer == "denied" and "flow.untrusted_to_sink" in why


# What docs/GATEWAY.md and docs/REFERENCE.md say one unreadable result refuses (F3-1).
ENCODED = "%" + "25" * 12 + "41"
UNREADABLE = {
    "readable": lambda: "agenda",
    "long": lambda: "lorem ipsum " * 340_000,
    "strings": lambda: ["x"] * 100_001,
    "nested": lambda: json.loads("[" * 70 + '"x"' + "]" * 70),
    "encoded": lambda: f"see {ENCODED} for the agenda",
    "encoded-secret": lambda: "pass" + f"word=Fake2Xk9{ENCODED}Zq81LmPw",
}
ALL = {"public", "public-accepts", "effects", "effects-accepts"}
STRICT_ARGS = {"public", "effects"}  # the sinks whose argument is not in accepts_untrusted


@pytest.mark.parametrize(
    ("dlp_results", "flag", "kinds", "refused"),
    [
        (None, None, ["long", "strings", "nested", "encoded-secret"], ALL),
        (None, "returns_untrusted", ["long", "strings", "nested", "encoded-secret"], ALL),
        (None, "returns_sensitive", ["long", "strings", "nested", "encoded"], ALL),
        (None, "returns_untrusted", ["encoded"], STRICT_ARGS),
        (None, None, ["readable", "encoded"], set()),
        (None, "returns_untrusted", ["readable"], set()),
        (None, "returns_sensitive", ["readable"], set()),
        (False, None, ["strings", "nested", "encoded-secret"], set()),
        (False, "returns_untrusted", ["strings", "nested", "encoded"], STRICT_ARGS),
        (False, "returns_sensitive", ["strings", "nested"], {"public", "public-accepts"}),
    ],
)
def test_which_sinks_an_unreadable_result_refuses(tmp_path, dlp_results, flag, kinds, refused):
    """In mode monitor, which delivers it: enforce mode withholds it (test_secfix_dec27_r2_F)."""
    docs = MCPServer("docs")

    @docs.tool(description="Search the docs")
    def search(q: str) -> dict[str, Any]:
        return {"page": UNREADABLE[q]()}

    async def outcome(kind, sink):
        mail = {
            "public_sink" if sink.startswith("public") else "side_effects": True,
            "accepts_untrusted": ["to"] if sink.endswith("accepts") else [],
            "args": {"to": {"type": "string"}},
        }
        top = {} if dlp_results is None else {"dataflow": {"dlp_results": dlp_results}}
        rules = policy({flag: True} if flag else {}, mail, taint={"enabled": False}, **top)
        g = Idle(tmp_path, False, rules)
        g.ups.servers["docs"] = docs
        gp = dataclasses.replace(g.cfg.policies.groups[0], mode="monitor")
        policies = dataclasses.replace(g.cfg.policies, groups=(gp,))
        g.cfg = dataclasses.replace(g.cfg, policies=policies)
        await g.use("docs__search", q=kind)
        return (await g.use("mail__send", to="lunch at noon"))[0]

    async def main():
        return {k: {s for s in ALL if await outcome(k, s) == "denied"} for k in kinds}

    assert run_async(main()) == dict.fromkeys(kinds, refused)


def test_records_survive_idling_over_http(tmp_path, monkeypatch):
    """The whole path: sessions, identity and the sweep handle() runs."""
    from agentsec.gateway import Gateway, load_config
    from agentsec.middleware.audit import MemorySink
    from tests.test_gateway_mcp import client, serving, write_config

    monkeypatch.setenv("AGENTSEC_STATE_URL", f"sqlite:///{(tmp_path / 's.db').as_posix()}")
    write_config(tmp_path)
    rules = {
        "version": 1,
        "dataflow": {"action": "deny"},
        "tools": {
            "docs__search": {"returns_sensitive": True, "args": {"q": {"type": "string"}}},
            "mail__send": SINK,
        },
    }
    (tmp_path / "policy.yaml").write_text(json.dumps(rules))
    cfg = load_config(tmp_path / "gateway.yaml")
    ups = Upstreams(docs=docs_server(), mail=mail_server())
    app = Gateway(
        cfg, sink=MemorySink(), mcp_connector=ups.connect, allow_unprotected_header_identity=True
    )

    async def use(url, name, args):
        async with client(url) as c:
            await c.list_tools()
            return await c.call_tool(name, args)

    with serving(app) as url:
        assert not asyncio.run(use(url, "docs__search", {"q": ASK})).is_error
        app._mcp._states["alice"].last_used -= 10 * cfg.mcp_session_idle_s
        assert asyncio.run(use(url, "mail__send", {"to": ASK})).is_error
    app.close()
    assert ups.servers["mail"].sent == []
