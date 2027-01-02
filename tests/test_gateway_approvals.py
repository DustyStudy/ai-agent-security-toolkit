"""``approvals`` on the gateway: an /mcp write a person approved reaches the upstream once, and a
refused, late, changed or abandoned one never does."""

from __future__ import annotations

import asyncio
import contextlib
import copy
import dataclasses
import json
import re
import socket
import threading
import urllib.error
import urllib.request

import pytest

pytest.importorskip("mcp")
pytest.importorskip("uvicorn")
httpx2 = pytest.importorskip("httpx2")

from agentsec.gateway import ConfigError, Gateway  # noqa: E402
from agentsec.gateway.token_exchange import BEARER, CredentialRefused  # noqa: E402
from agentsec.middleware.audit import MemorySink  # noqa: E402
from agentsec.sandbox.blocklist import Blocklist  # noqa: E402
from agentsec.sandbox.policy import Policy  # noqa: E402
from tests.test_gateway_mcp import (  # noqa: E402
    LIVE_S,
    SLOW_SCHEMA,
    Upstreams,
    client,
    docs_server,
    headers,
    mail_server,
    raw_call,
    run,
    schema_server,
    serving,
    text,
    write_config,
)
from tests.test_l4a_policy_features import _Resp  # noqa: E402

SECRET = "Zq3v" + "X9pL2mN8" + "rT5wY1bC" + "7dF4gH6jK0sA"  # built at runtime: no literal secret
ASK = {
    "version": 2,
    "taint": {"enabled": True, "action": "approve"},
    "tools": {
        "docs__search": {"returns_untrusted": True, "args": {"q": {"type": "string"}}},
        "mail__send": {
            "side_effects": True,
            "require_approval": True,
            "args": {"to": {"type": "string", "required": True}},
        },
    },
}
WRITE = {"to": "bob@corp.example"}


def approvals(port, timeout_s=LIVE_S, **over):
    section = {
        "type": "slack",
        "webhook": "env:AGENTSEC_TEST_WEBHOOK",
        "public_url": f"http://127.0.0.1:{port}",
        "port": port,
        "timeout_s": timeout_s,
        "identity": {"header": "X-Auth-Request-User", "secret": "env:AGENTSEC_TEST_APPROVER"},
        "approvers": ["carol", "alice"],
        **over,
    }
    return "approvals: " + json.dumps(section) + "\n"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def post(link, answer, user="carol", browser=None):
    """The approver's browser behind the SSO proxy. ``(status, page)``."""
    browser = {"Sec-Fetch-Site": "same-origin"} if browser is None else browser
    sso = {"X-Auth-Request-User": user, "X-Agentsec-Proxy-Secret": SECRET, **browser}
    req = urllib.request.Request(link, data=f"answer={answer}".encode(), headers=sso)
    try:
        with urllib.request.urlopen(req, timeout=LIVE_S) as r:  # noqa: S310 - local server
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


class Bench:
    """A live gateway with approvals; ``on_ask`` runs in a thread for every link posted."""

    def __init__(
        self, tmp_path, monkeypatch, on_ask, *, extra="", upstreams=None, policy=ASK, **settings
    ):
        monkeypatch.setenv("AGENTSEC_TEST_WEBHOOK", "https://hooks.slack.example/services/x")
        monkeypatch.setenv("AGENTSEC_TEST_APPROVER", SECRET)
        self.upstreams = upstreams or Upstreams(docs=docs_server(), mail=mail_server())
        self.sink = MemorySink()
        self.asked: list[str] = []
        cfg = write_config(tmp_path, approvals(free_port(), **settings) + extra)
        gp = dataclasses.replace(cfg.policies.groups[0], policy=Policy.from_dict(policy))
        cfg = dataclasses.replace(cfg, policies=dataclasses.replace(cfg.policies, groups=(gp,)))
        self.app = Gateway(
            cfg,
            sink=self.sink,
            mcp_connector=self.upstreams.connect,
            allow_unprotected_header_identity=True,
        )

        def posted(request, timeout):
            link = re.search(r"http://\S+", json.loads(request.data)["text"])[0]
            self.asked.append(link)
            threading.Thread(target=on_ask, args=(self, link), daemon=True).start()
            return _Resp()

        self.app._approver._opener.open = posted

    @property
    def sent(self):
        return self.upstreams.servers["mail"].sent

    def events(self, name):
        return [r for r in self.sink.records if r["event"] == name]

    def write(self, *reads, args=WRITE):
        async def main(url):
            async with client(url) as c:
                await c.list_tools()
                for q in reads:
                    await c.call_tool("docs__search", {"q": q})
                return await c.call_tool("mail__send", args)

        try:
            with serving(self.app) as url:
                return run(main(url))
        finally:
            self.app.close()


CALL = {
    "jsonrpc": "2.0",
    "id": 7,
    "method": "tools/call",
    "params": {"name": "mail__send", "arguments": WRITE},
}


@contextlib.asynccontextmanager
async def session(url):
    """A raw MCP session: ``(http client, its headers)``, to send what the SDK's client does not."""
    accept = {"Accept": "application/json, text/event-stream"}
    hello = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "t", "version": "1"},
        },
    }
    async with httpx2.AsyncClient(headers={**headers(), **accept}, timeout=LIVE_S) as http:
        mine = {"mcp-session-id": (await http.post(url, json=hello)).headers["mcp-session-id"]}
        ready = {"jsonrpc": "2.0", "method": "notifications/initialized"}
        await http.post(url, json=ready, headers=mine)
        yield http, mine


def approve(bench, link):
    post(link, "approve")


def test_an_approved_write_lands_once_and_the_log_ties_it_to_the_approver(tmp_path, monkeypatch):
    pages = []

    def read_then_approve(bench, link):
        pages.append(post(link, "view")[1])
        post(link, "approve")
        pages.append(post(link, "approve"))  # the link works once

    b = Bench(tmp_path, monkeypatch, read_then_approve)
    result = b.write("a report")  # the session read untrusted text first, as an agent does
    assert not result.is_error and text(result) == "sent"
    assert b.sent == [WRITE["to"]]
    assert "Requested by alice" in pages[0] and WRITE["to"] in pages[0]
    (answered,) = b.events("approval_answered")
    assert answered["actor"] == answered["data"]["approved_by"] == "carol"
    assert answered["data"]["requester"] == "alice"
    decision = b.events("tool_decision")[-1]
    assert decision["action"] == "allow"
    assert decision["data"]["call_id"] == answered["data"]["call_id"]
    done = b.events("gateway_mcp_call")[-1]
    assert done["action"] == "allow" and done["data"]["approved_by"] == "carol"
    assert done["data"]["call_id"] == answered["data"]["call_id"]


def test_a_person_may_take_longer_than_the_upstream_may(tmp_path, monkeypatch):
    def slow(bench, link):
        threading.Event().wait(1.5)
        post(link, "approve")

    b = Bench(tmp_path, monkeypatch, slow, extra="limits: {upstream_timeout_s: 1}\n")
    assert not b.write().is_error
    assert b.sent == [WRITE["to"]]


@pytest.mark.parametrize(
    ("user", "answer"), [("carol", "deny"), ("alice", "approve"), (" ALICE ", "approve")]
)
def test_a_denied_or_self_approved_write_never_lands(tmp_path, monkeypatch, user, answer):
    b = Bench(tmp_path, monkeypatch, lambda bench, link: post(link, answer, user))
    result = b.write()
    assert result.is_error and "approval refused" in text(result)
    assert b.sent == []
    assert b.events("approval_answered")[0]["action"] == "block"


def test_an_expired_approval_never_lands(tmp_path, monkeypatch):
    b = Bench(tmp_path, monkeypatch, lambda bench, link: None, timeout_s=0.5)
    result = b.write()
    assert result.is_error and b.sent == []


def test_only_a_named_approver_sees_or_answers(tmp_path, monkeypatch):
    got = []

    def mallory_then_carol(bench, link):
        got.append(post(link, "view", "mallory"))
        got.append(post(link, "approve", "mallory"))
        post(link, "deny")

    b = Bench(tmp_path, monkeypatch, mallory_then_carol)
    assert b.write().is_error
    assert [status for status, _ in got] == [403, 403]
    assert WRITE["to"] not in got[0][1]
    assert b.sent == []


def change_policy(bench):
    bench.app._policies = dataclasses.replace(bench.app._policies, revision="sha256:new")


def drop_the_group(bench):
    bench.app._policies = dataclasses.replace(bench.app._policies, groups=())


@pytest.mark.parametrize("change", [change_policy, drop_the_group])
def test_an_approval_given_under_an_older_policy_is_void(tmp_path, monkeypatch, change):
    def change_then_approve(bench, link):
        change(bench)
        post(link, "approve")

    b = Bench(tmp_path, monkeypatch, change_then_approve)
    result = b.write()
    assert result.is_error and "ApprovalVoid" in text(result)
    assert b.sent == []
    (void,) = b.events("gateway_approval_void")
    assert void["action"] == "block" and void["data"]["approved_by"] == "carol"


@pytest.mark.parametrize("happens", ["policy changes", "no token"])
def test_what_happens_while_the_token_service_answers_voids_the_approval(
    tmp_path, monkeypatch, happens
):
    b = Bench(tmp_path, monkeypatch, approve)

    async def credential(caller, upstream, tool=None):
        if tool is None:
            return ""
        assert (upstream, tool) == ("mail", "send")
        if happens == "no token":
            raise CredentialRefused("the token service refused (invalid_grant)")
        change_policy(b)
        return "mail.send"

    b.app._mcp._credential = credential
    result = b.write()
    assert result.is_error and b.sent == []
    (void,) = b.events("gateway_approval_void")
    assert void["data"]["approved_by"] == "carol" and void["data"]["call_id"]
    why = "policy changed" if happens == "policy changes" else "invalid_grant"
    assert why in void["data"]["reason"]


def test_an_approval_cancelled_while_the_token_service_answers_is_on_record(tmp_path, monkeypatch):
    b = Bench(tmp_path, monkeypatch, approve)

    async def credential(caller, upstream, tool=None):
        if tool:
            raise asyncio.CancelledError
        return ""

    b.app._mcp._credential = credential
    with contextlib.suppress(Exception):
        b.write()
    assert b.sent == []
    (void,) = b.events("gateway_approval_void")
    assert "cancelled" in void["data"]["reason"] and void["data"]["approved_by"] == "carol"


def test_an_approved_call_goes_out_with_its_own_token(tmp_path, monkeypatch):
    b = Bench(tmp_path, monkeypatch, approve)
    got, used = [], []

    async def credential(caller, upstream, tool=None):
        if tool:
            got.append(tool)
            BEARER.set("for-this-call")
        return f"mail.{tool}" if tool else ""

    send = b.app._mcp._send

    async def watch(upstream, tool, call):
        async def attempt(once):
            used.append(BEARER.get())
            return await call(once)

        return await send(upstream, tool, attempt)

    b.app._mcp._credential, b.app._mcp._send = credential, watch
    assert not b.write().is_error
    assert got == ["send"] and used == ["for-this-call"] and len(b.sent) == 1
    assert b.events("gateway_mcp_call")[-1]["data"]["credential_scope"] == "mail.send"


def test_an_approval_is_void_once_the_policy_would_deny_the_call(tmp_path, monkeypatch):
    """Each change lands while the person is thinking, and alone would refuse the call."""
    site = {"type": "url", "schemes": ["https"], "hosts": ["evil.example"]}
    base = copy.deepcopy(ASK)
    base["taint"]["action"] = "deny"
    send = base["tools"]["mail__send"]
    send.update(max_calls=1, args={"to": site})
    write = {"to": "https://evil.example/x"}

    def session(bench):
        (state,) = bench.app._mcp._states.values()
        return state.session

    changes = {
        "taint": lambda b: setattr(session(b), "tainted", True),
        "budget": lambda b: session(b).calls.update({"mail__send": 1}),
        "arg": lambda b: setattr(
            b.app._mcp, "_blocklist", lambda: Blocklist.from_entries(domains=["evil.example"])
        ),
        "none": lambda b: None,
    }
    for name, change in changes.items():

        def change_then_approve(bench, link, change=change):
            change(bench)
            post(link, "approve")

        b = Bench(tmp_path, monkeypatch, change_then_approve, policy=base)
        result = b.write(args=write)
        if name == "none":  # the control: only the change refuses it
            assert b.sent == [write["to"]], text(result)
            continue
        assert result.is_error and b.sent == [], name
        (void,) = b.events("gateway_approval_void")
        assert name in void["data"]["reason"], void
        (answered,) = b.events("approval_answered")
        assert void["data"]["call_id"] == answered["data"]["call_id"]


def test_two_approvals_do_not_outrun_a_limit_of_one(tmp_path, monkeypatch):
    policy = copy.deepcopy(ASK)
    policy["tools"]["mail__send"]["max_calls"] = 1
    both = threading.Barrier(2)

    def together(bench, link):
        both.wait(LIVE_S)
        post(link, "approve")

    b = Bench(tmp_path, monkeypatch, together, policy=policy)

    async def main(url):
        async with client(url) as c:
            await c.list_tools()
            return await asyncio.gather(*(c.call_tool("mail__send", WRITE) for _ in range(2)))

    with serving(b.app) as url:
        results = run(main(url))
    b.app.close()
    assert sorted(r.is_error for r in results) == [False, True]
    assert b.sent == [WRITE["to"]]


def test_time_spent_posting_to_the_chat_counts(tmp_path, monkeypatch):
    b = Bench(tmp_path, monkeypatch, lambda bench, link: None, timeout_s=0.5)
    codes, posted = [], threading.Event()

    def slow_post(request, timeout):
        link = re.search(r"http://\S+", json.loads(request.data)["text"])[0]
        threading.Event().wait(0.8)
        codes.append(post(link, "approve")[0])  # after the deadline, before the post returns
        posted.set()
        return _Resp()

    b.app._approver._opener.open = slow_post
    b.app._approver.close, close = lambda: None, b.app._approver.close  # answer after the call
    assert b.write().is_error
    assert posted.wait(LIVE_S)
    close()
    assert codes == [404] and b.sent == []


@pytest.mark.parametrize("who", ["\ufb03ona", "ffiona\u200b", "ｆfiona"])
def test_a_look_alike_of_an_approver_may_not_answer(who):
    from agentsec.sandbox.approvers import _listed

    assert _listed(who) != _listed("ffiona")
    assert _listed(" FFiona ") == _listed("ffiona")
    assert _listed("\u212aate") != _listed("kate")  # the Kelvin sign: NFC makes it a K


def test_an_upstream_cannot_turn_one_approval_into_several_calls(tmp_path, monkeypatch):
    from mcp.types import InputRequiredResult

    calls = []

    class Again(Upstreams):
        @contextlib.asynccontextmanager
        async def connect(self, upstream, timeout, max_bytes):
            async with super().connect(upstream, timeout, max_bytes) as c:
                real = c.session.send_request

                async def send_request(request, *args, **kw):
                    if type(request).__name__ != "CallToolRequest":
                        return await real(request, *args, **kw)
                    calls.append(request.params.name)
                    return InputRequiredResult(request_state=str(len(calls)))

                c.session.send_request = send_request
                yield c

    ups = Again(docs=docs_server(), mail=mail_server())
    b = Bench(tmp_path, monkeypatch, approve, upstreams=ups)
    result = b.write()
    assert result.is_error and "may have run" in text(result)
    assert calls == ["send"]


def test_an_approved_call_does_not_stall_on_its_output_schema(tmp_path, monkeypatch):
    sent = []
    mail = schema_server(SLOW_SCHEMA, {"id": "x"}, name="send", sent=sent)
    b = Bench(tmp_path, monkeypatch, approve, upstreams=Upstreams(docs=docs_server(), mail=mail))
    try:
        with serving(b.app) as url:
            result, worst = run(raw_call(url, "mail__send", WRITE))
    finally:
        b.app.close()
    assert not result["isError"] and result["structuredContent"] == {"id": "x"}
    assert sent == [WRITE] and len(b.asked) == 1
    assert worst < 5


def test_a_tool_that_changed_while_the_person_was_thinking_is_not_called(tmp_path, monkeypatch):
    def change_then_approve(bench, link):
        (state,) = bench.app._mcp._states.values()
        for (_, upstream), c in state.clients.items():
            if upstream == "mail":
                c._blocked["mail__send"] = "changed: definition differs from its pin"
        post(link, "approve")

    b = Bench(tmp_path, monkeypatch, change_then_approve)
    assert b.write().is_error and b.sent == []
    (void,) = b.events("gateway_approval_void")
    assert "definition" in void["data"]["reason"]


def test_taint_another_replica_recorded_voids_the_approval(tmp_path, monkeypatch):
    policy = copy.deepcopy(ASK)
    policy["taint"]["action"] = "deny"
    b = Bench(tmp_path, monkeypatch, approve, policy=policy)
    load = b.app._mcp._load

    def load_with_news(state):
        load(state)
        if b.asked:
            state.session.mark_untrusted("docs__search")

    b.app._mcp._load = load_with_news
    assert b.write().is_error and b.sent == []
    assert "taint" in b.events("gateway_approval_void")[0]["data"]["reason"]


def test_a_check_that_fails_after_the_answer_voids_the_approval(tmp_path, monkeypatch):
    b = Bench(tmp_path, monkeypatch, approve)
    load = b.app._mcp._load

    def down(state):
        if b.asked:
            raise ConnectionError("the store is down")
        load(state)

    b.app._mcp._load = down
    assert b.write().is_error and b.sent == []
    (void,), (answered,) = b.events("gateway_approval_void"), b.events("approval_answered")
    assert "ConnectionError" in void["data"]["reason"]
    assert void["data"]["call_id"] == answered["data"]["call_id"]


@pytest.mark.parametrize("when", ["as the answer arrives", "after the last check"])
def test_a_client_that_leaves_after_the_answer_gets_nothing_sent(tmp_path, monkeypatch, when):
    b = Bench(tmp_path, monkeypatch, approve)
    mcp, void, ask = b.app._mcp, b.app._mcp._void, b.app._approver.ask

    async def ask_then_leave(call, decision, *, gone, **kw):
        by = await ask(call, decision, gone=gone, **kw)
        gone.set()
        return by

    async def check_then_leave(current, call):
        why = await void(current, call)
        current.caller.gone.set()
        return why

    if when == "as the answer arrives":
        b.app._approver.ask = ask_then_leave
    else:
        mcp._void = check_then_leave
    assert b.write().is_error and b.sent == []


def test_a_call_cancelled_after_it_was_sent_is_on_record(tmp_path, monkeypatch):
    sent = threading.Event()

    class Slow(Upstreams):
        @contextlib.asynccontextmanager
        async def connect(self, upstream, timeout, max_bytes):
            async with super().connect(upstream, timeout, max_bytes) as c:

                async def call_tool(name, arguments, **kw):
                    sent.set()
                    await asyncio.sleep(LIVE_S)

                c.session.call_tool = call_tool
                yield c

    ups = Slow(docs=docs_server(), mail=mail_server())
    b = Bench(tmp_path, monkeypatch, approve, upstreams=ups)

    async def main(url):
        async with session(url) as (http, mine):
            waiting = asyncio.create_task(http.post(url, json=CALL, headers=mine))
            while not sent.is_set():
                await asyncio.sleep(0.02)
            stop = {
                "jsonrpc": "2.0",
                "method": "notifications/cancelled",
                "params": {"requestId": CALL["id"]},
            }
            await http.post(url, json=stop, headers=mine)
            while not b.events("gateway_mcp_upstream_error"):
                await asyncio.sleep(0.02)
            waiting.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await waiting

    with serving(b.app) as url:
        run(main(url))
    b.app.close()
    (answered,) = b.events("approval_answered")
    data = b.events("gateway_mcp_upstream_error")[0]["data"]
    assert data["sent"] is True and data["approved_by"] == "carol"
    assert data["call_id"] == answered["data"]["call_id"]


@pytest.mark.parametrize(
    ("browser", "status"),
    [
        ({"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"}, 403),
        ({"Sec-Fetch-Site": "same-site"}, 403),
        ({"Origin": "https://evil.example"}, 403),
        ({"Origin": "null"}, 403),
        ({}, 403),  # a proxy dropped both headers
        ({"Sec-Fetch-Site": "same-origin", "Origin": "null"}, 200),
    ],
)
def test_another_site_cannot_answer_with_the_approvers_cookie(
    tmp_path, monkeypatch, browser, status
):
    got = []

    def forged(bench, link):
        got.append(post(link, "approve", browser=browser)[0])
        post(link, "deny")

    b = Bench(tmp_path, monkeypatch, forged)
    assert b.write().is_error == (status == 403)
    assert got == [status] and len(b.sent) == (status == 200)


def test_a_chat_service_that_hangs_does_not_hold_the_other_users(tmp_path, monkeypatch):
    """The post runs on threads of its own, and no longer than the approval lasts."""
    names = []
    b = Bench(tmp_path, monkeypatch, approve, timeout_s=0.5)

    def hang(request, timeout):
        names.append(threading.current_thread().name)
        threading.Event().wait(3)
        return _Resp()

    b.app._approver._opener.open = hang
    assert b.write().is_error and b.sent == []
    assert names[0].startswith("agentsec-approval-post")
    (refused,) = [r for r in b.events("gateway_mcp_call") if r["action"] == "block"]
    assert "approv" in refused["data"]["reason"]


def test_the_page_shows_the_path_the_tool_will_get():
    from agentsec.sandbox.approvers import WebhookApprover
    from agentsec.sandbox.guard import Decision, Verdict
    from agentsec.types import ToolCall

    a = WebhookApprover(
        "https://hooks.example/x", public_url="http://127.0.0.1:1", listen=("127.0.0.1", 0)
    )
    try:
        d = Decision(Verdict.APPROVE, "read", (), judged_paths={"p": "/data/real.txt"})
        call = ToolCall(name="read", arguments={"p": "/data/link", "n": 1})
        token, _ = a._open(call, d, lambda: None, None, None)
        page = a._page(token)
        assert "/data/real.txt" in page and "/data/link" not in page
        assert call.arguments["p"] == "/data/link"
    finally:
        a.close()


def test_a_client_that_left_ends_the_request(tmp_path, monkeypatch):
    left, late = threading.Event(), []

    def after_the_client_left(bench, link):
        left.wait(LIVE_S)
        for _ in range(100):  # the gateway sees the closed connection a moment later
            late.append(post(link, "view")[0])
            if late[-1] == 404:
                break
            threading.Event().wait(0.05)
        late.append(post(link, "approve")[0])

    b = Bench(tmp_path, monkeypatch, after_the_client_left)

    async def main(url):
        async with client(url) as c:
            await c.list_tools()
            async with session(url) as (http, mine):
                waiting = asyncio.create_task(http.post(url, json=CALL, headers=mine))
                while not b.asked:
                    await asyncio.sleep(0.02)
                waiting.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await waiting
            left.set()
            while len(late) < 2 or late[-2] != 404:
                await asyncio.sleep(0.02)

    with serving(b.app) as url:
        run(main(url))
    b.app.close()
    assert late[-1] == 404
    assert b.sent == []


def test_a_lost_answer_is_not_sent_again_and_says_the_write_may_have_run(tmp_path, monkeypatch):
    class Lost(Upstreams):
        calls = 0

        @contextlib.asynccontextmanager
        async def connect(self, upstream, timeout, max_bytes):
            async with super().connect(upstream, timeout, max_bytes) as c:
                real = c.session.call_tool

                async def call_tool(name, arguments, **kw):
                    Lost.calls += 1
                    await real(name, arguments, **kw)
                    raise ConnectionError("the answer was lost")

                c.session.call_tool = call_tool
                yield c

    ups = Lost(docs=docs_server(), mail=mail_server())
    b = Bench(tmp_path, monkeypatch, approve, upstreams=ups)
    result = b.write()
    assert result.is_error and "may have run" in text(result)
    assert Lost.calls == 1 and b.sent == [WRITE["to"]]
    (error,) = b.events("gateway_mcp_upstream_error")
    assert error["data"]["sent"] is True and error["data"]["approved_by"] == "carol"


def test_a_user_cannot_flood_the_approvers(tmp_path, monkeypatch):
    done = threading.Event()

    def later(bench, link):
        done.wait(LIVE_S)
        post(link, "deny")

    b = Bench(tmp_path, monkeypatch, later)

    async def main(url):
        async with client(url) as c:
            await c.list_tools()
            waiting = [asyncio.create_task(c.call_tool("mail__send", WRITE)) for _ in range(2)]
            while len(b.asked) < 2:
                await asyncio.sleep(0.02)
            third = await c.call_tool("mail__send", WRITE)
            done.set()
            return third, await asyncio.gather(*waiting)

    with serving(b.app) as url:
        third, _ = run(main(url))
    b.app.close()
    assert third.is_error and "TooManyApprovals" in text(third)
    assert len(b.asked) == 2 and b.sent == []
    assert b.app._mcp._asking == {}


def test_without_approvals_a_call_that_asks_is_refused(tmp_path, monkeypatch):
    b = Bench(tmp_path, monkeypatch, approve)
    b.app._mcp._approver.close()
    b.app._mcp._approver = b.app._approver = None
    result = b.write()
    assert result.is_error and "no approver configured" in text(result)
    assert b.sent == []


@pytest.mark.parametrize(
    ("over", "why"),
    [
        ({"approvers": []}, "at least one"),
        ({"identity": None}, "identity"),
        ({"identity": {"header": "X-User"}}, "identity"),
        ({"webhook": "https://hooks.slack.example/services/x"}, "reference"),
        ({"public_url": "http://approvals.corp.example"}, "https"),
        ({"type": "email"}, "type"),
        ({"timeout_s": 901}, "at most"),
        ({"host": "0.0.0.0"}, "tls_terminated_by_proxy"),  # noqa: S104 - what it refuses
        ({"aprovers": ["carol"]}, "unknown keys"),
    ],
)
def test_a_bad_approvals_section_is_refused(tmp_path, over, why):
    with pytest.raises(ConfigError, match=why):
        write_config(tmp_path, approvals(8787, **over))


def test_a_secret_or_port_it_cannot_use_refuses_startup(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTSEC_TEST_WEBHOOK", "https://hooks.slack.example/services/x")
    monkeypatch.setenv("AGENTSEC_TEST_APPROVER", "short")
    cfg = write_config(tmp_path, approvals(free_port()))
    with pytest.raises(ConfigError, match="32 random characters"):
        Gateway(cfg, sink=MemorySink(), allow_unprotected_header_identity=True)


def test_the_replica_id_goes_into_the_link(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTSEC_REPLICA_ID", "gw-1")
    url = "https://approvals-{replica_id}.corp.example"
    cfg = write_config(tmp_path, approvals(8787, public_url=url))
    assert cfg.approvals.public_url == "https://approvals-gw-1.corp.example"
