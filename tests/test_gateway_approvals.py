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
from agentsec.middleware.audit import MemorySink  # noqa: E402
from agentsec.sandbox.blocklist import Blocklist  # noqa: E402
from agentsec.sandbox.policy import Policy  # noqa: E402
from tests.test_gateway_mcp import (  # noqa: E402
    LIVE_S,
    Upstreams,
    client,
    docs_server,
    headers,
    mail_server,
    run,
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


def post(link, answer, user="carol"):
    """The approver's browser behind the SSO proxy. ``(status, page)``."""
    sso = {"X-Auth-Request-User": user, "X-Agentsec-Proxy-Secret": SECRET}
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
    codes = []

    def slow_post(request, timeout):
        link = re.search(r"http://\S+", json.loads(request.data)["text"])[0]
        threading.Event().wait(0.8)
        codes.append(post(link, "approve")[0])  # after the deadline, before the post returns
        return _Resp()

    b.app._approver._opener.open = slow_post
    assert b.write().is_error
    assert codes == [404] and b.sent == []


@pytest.mark.parametrize("who", ["ﬃona", "ffiona\u200b", "ｆfiona"])
def test_a_look_alike_of_an_approver_may_not_answer(who):
    from agentsec.sandbox.approvers import _listed

    assert _listed(who) != _listed("ffiona")
    assert _listed(" FFiona ") == _listed("ffiona")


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
    call = {
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {"name": "mail__send", "arguments": WRITE},
    }

    async def main(url):
        async with client(url) as c:
            await c.list_tools()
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
                sid = (await http.post(url, json=hello)).headers["mcp-session-id"]
                ready = {"jsonrpc": "2.0", "method": "notifications/initialized"}
                mine = {"mcp-session-id": sid}
                await http.post(url, json=ready, headers=mine)
                waiting = asyncio.create_task(http.post(url, json=call, headers=mine))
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
                real = c.call_tool

                async def call_tool(name, arguments, **kw):
                    Lost.calls += 1
                    await real(name, arguments, **kw)
                    raise ConnectionError("the answer was lost")

                c.call_tool = call_tool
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
