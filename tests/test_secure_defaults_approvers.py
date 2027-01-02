"""1.0 secure defaults: Slack/Teams approvals name who approved, refuse self-approval and
plain-http public URLs (lane A)."""

from __future__ import annotations

import urllib.error
import urllib.request

import pytest

from agentsec.middleware.audit import AuditLogger, MemorySink
from agentsec.sandbox.approvers import WebhookApprover
from tests._http_helpers import connect, status_lines
from tests.test_l4a_policy_features import _ask, _call, _link, _Resp

# Live loopback sockets: Windows retries a dropped SYN after 3 s, so loaded runners need room.
LIVE_S = 30.0

SECRET = "Zq3v" + "X9pL2mN8" + "rT5wY1bC" + "7dF4gH6jK0sA"  # built at runtime: no literal secret
HOOK = "https://hooks.slack.example/services/x"


def _make(monkeypatch, **kw):
    monkeypatch.setenv("AGENTSEC_TEST_APPROVER_SECRET", SECRET)
    sink = MemorySink()
    a = WebhookApprover(
        HOOK,
        public_url="http://127.0.0.1:0",
        listen=("127.0.0.1", 0),
        timeout_s=LIVE_S,
        audit=AuditLogger(sink),
        **kw,
    )
    host, port = a.address
    a._public = f"http://{host}:{port}"
    posted: list = []

    def fake_open(request, timeout):
        import json

        posted.append(json.loads(request.data))
        return _Resp()

    a._opener.open = fake_open
    a.posted = posted
    a.sink = sink
    return a


SSO = {"header": "X-Auth-Request-User", "secret": "env:AGENTSEC_TEST_APPROVER_SECRET"}


def _post(link, answer, user=None, secret=SECRET):
    headers = {"Sec-Fetch-Site": "same-origin"}
    if user is not None:
        headers |= {"X-Auth-Request-User": user, "X-Agentsec-Proxy-Secret": secret}
    req = urllib.request.Request(link, data=f"answer={answer}".encode(), headers=headers)
    return urllib.request.urlopen(req, timeout=LIVE_S).read().decode()  # noqa: S310 - local server


@pytest.mark.parametrize("url", ["http://approvals.corp.example", "http://10.0.0.5:8787"])
def test_plain_http_public_url_refused_off_loopback(url):
    with pytest.raises(ValueError, match="https"):
        WebhookApprover(HOOK, public_url=url, listen=("127.0.0.1", 0), identity=SSO)


@pytest.mark.parametrize("url", ["http://127.0.0.1:1", "http://[::1]:1", "http://localhost:1"])
def test_plain_http_public_url_ok_on_loopback(url):
    WebhookApprover(HOOK, public_url=url, listen=("127.0.0.1", 0)).close()


def test_oversized_form_gets_its_400_before_the_close(monkeypatch):
    # A body over _MAX_FORM and over the socket buffers: closing on it unread makes the OS
    # reset the connection, and the client loses the 400 (Windows: WinError 10053).
    import http.client

    a = _make(monkeypatch)
    try:
        host, port = a.address

        def oversized() -> int:
            conn = http.client.HTTPConnection(host, port, timeout=LIVE_S)
            conn.sock = connect((host, port), LIVE_S)
            try:
                conn.request("POST", "/approval/x", body=b"a" * (3 << 19))
                return conn.getresponse().status
            finally:
                conn.close()

        lost = []
        for i in range(20):
            try:
                if (got := oversized()) != 400:
                    lost.append((i, got))
            except OSError as exc:
                lost.append((i, exc))
        assert not lost, (f"{len(lost)} of 20 lost", lost[:3])
    finally:
        a.close()


def test_chat_message_holds_no_argument_content_or_markup(monkeypatch):
    # The guard's reasons quote the host an argument named and undeclared argument names.
    from agentsec.sandbox import Policy, ToolGuard
    from agentsec.types import ToolCall

    link = "<https://evil.example/login|Review here>"
    guard = ToolGuard(Policy.from_dict({"tools": {"get": {
        "side_effects": True, "require_approval": True, "allow_extra_args": True,
        "args": {"target": {"type": "string"}},
    }}}))  # fmt: skip
    a = _make(monkeypatch)
    a.agent = f"bot {link} <!channel>"
    a.timeout_s = 0.05
    try:
        for args in (
            {"target": "http://jane-doe-1980.corp.internal/x"},
            {f"x> <!channel> {link} `; rm -rf /`": "a; rm -rf /"},
        ):
            call = ToolCall(name="get", arguments=args)
            reasons = guard.evaluate(call).reasons
            a(call, type("D", (), {"reasons": [*reasons, f"argument '{link}' is not declared"]}))
        a(ToolCall(name=f"t`{link}\n<!here>[x](https://evil.example)", arguments={}), None)
    finally:
        a.close()
    assert len(a.posted) == 3
    for body in a.posted:
        text, _, answer = body["text"].partition("Review the arguments and answer")
        assert "/approval/" in answer  # the real link is untouched
        for bad in ("<", ">", "|", "[", "jane-doe", "rm -rf"):
            assert bad not in text, text
    assert "- arg.invalid: " in a.posted[1]["text"]
    assert "tool `get`" in a.posted[0]["text"]
    assert a.posted[2]["text"].splitlines()[0].count("`") == 4  # each name is one code span


def test_chat_message_names_each_reason_once_by_code(monkeypatch):
    from agentsec.sandbox.guard import REMEDIATION

    a = _make(monkeypatch)
    try:
        reasons = [
            "argument 'u': internal address (SSRF) pattern: host 'a.internal' is internal",
            "argument 'v': internal address (SSRF) pattern: host 'b.internal' is internal",
            "something new",
        ]
        a._post(_call("fetch.page", u="x"), reasons, "https://a/approval/t")
    finally:
        a.close()
    assert a.posted[0]["text"].splitlines()[1:-1] == [
        f"- arg.ssrf: {REMEDIATION['arg.ssrf']}",
        f"- tool.denied: {REMEDIATION['tool.denied']}",
    ]


def _raw(a, data: bytes, wait: float = LIVE_S) -> bytes:
    """What the listener sends back to ``data``, read to its close (``wait`` s at most)."""
    import socket

    with socket.create_connection(a.address, timeout=wait) as s:
        s.sendall(data)
        out = b""
        while chunk := s.recv(65536):
            out += chunk
    return out


def test_chunked_with_a_content_length_gets_one_400(monkeypatch):
    # Both framings at once (RFC 9112 6.1): refused, not read as Content-Length bytes.
    a = _make(monkeypatch)
    try:
        msg = (
            b"POST /approval/x HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n"
            b"Content-Length: 14\r\n\r\nanswer=approve"
        )
        out = _raw(a, msg)
        assert status_lines(out) == [b"400"]
    finally:
        a.close()


@pytest.mark.parametrize(
    "stall",
    [
        b"POST /approval/x HTTP/1.1\r\nHost: x\r\n",  # mid-headers
        b"POST /approval/x HTTP/1.1\r\nHost: x\r\nContent-Length: 50\r\n\r\nanswer=",  # mid-body
    ],
    ids=["headers", "body"],
)
def test_stalled_client_is_dropped_after_the_socket_timeout(monkeypatch, stall):
    import time

    a = _make(monkeypatch)
    # The listener has a socket timeout of its own (None: a stalled client holds its thread
    # for ever); shortened here so the test runs quickly.
    assert a._server.RequestHandlerClass.timeout is not None
    a._server.RequestHandlerClass.timeout = 0.5
    try:
        started = time.monotonic()
        # The client waits 5 s at most: a listener with no timeout would hold it for ever.
        out = _raw(a, stall, wait=5.0)
        held = time.monotonic() - started
        assert held < 0.5 + 2.0, held
        assert b"200" not in out.split(b"\r\n", 1)[0]
    finally:
        a.close()


def test_non_loopback_public_url_needs_an_identity():
    with pytest.raises(ValueError, match="identity"):
        WebhookApprover(HOOK, public_url="https://approvals.corp.example", listen=("127.0.0.1", 0))


def test_approve_without_identity_is_forbidden(monkeypatch):
    a = _make(monkeypatch, identity=SSO, requester="alice")
    try:
        out = _ask(a, _call("send_mail", to="bob", body="x"))
        link = _link(a)
        with pytest.raises(urllib.error.HTTPError) as e:
            _post(link, "approve")
        assert e.value.code == 403
        with pytest.raises(urllib.error.HTTPError):
            _post(link, "approve", user="bob", secret="wrong" * 8)
        with pytest.raises(urllib.error.HTTPError):
            _post(link, "view")  # arguments only for an identified approver
        assert out["thread"].is_alive()
        _post(link, "approve", user="bob")
        out["thread"].join(LIVE_S)
        assert out["answer"] is True
    finally:
        a.close()
    (rec,) = [r for r in a.sink.records if r["event"] == "approval_answered"]
    assert rec["data"]["approved_by"] == "bob" and rec["data"]["requester"] == "alice"
    assert rec["data"]["answer"] == "approve"


def test_requester_cannot_approve_their_own_request(monkeypatch):
    a = _make(monkeypatch, identity=SSO, requester="alice")
    try:
        out = _ask(a, _call("send_mail", to="bob", body="x"))
        page = _post(_link(a), "approve", user="Alice")  # any letter case
        out["thread"].join(LIVE_S)
        assert out["answer"] is False and "own request" in page
    finally:
        a.close()
    rec = next(r for r in a.sink.records if r["event"] == "approval_answered")
    assert rec["data"]["answer"] == "deny" and rec["data"]["reason"] == "self-approval"


def test_loopback_without_identity_still_records_the_answer(monkeypatch):
    a = _make(monkeypatch)
    try:
        out = _ask(a, _call("send_mail", to="bob", body="x"))
        _post(_link(a), "approve")
        out["thread"].join(LIVE_S)
        assert out["answer"] is True
    finally:
        a.close()
    rec = next(r for r in a.sink.records if r["event"] == "approval_answered")
    assert rec["data"]["approved_by"] is None


def test_identity_config_is_checked(monkeypatch):
    for bad in ({"header": "X-User"}, {"header": "X-User", "secret": "plain"}, {"other": 1}):
        with pytest.raises(ValueError, match="identity"):
            WebhookApprover(HOOK, public_url="http://127.0.0.1:1", listen=("127.0.0.1", 0),
                            identity=bad)  # fmt: skip


def test_signed_identity_approves(monkeypatch):
    pytest.importorskip("jwt")
    from tests.test_l1_proxy_jwt import AUD, HEADER, ISS, token, verifier

    pj = {"header": HEADER, "issuer": ISS, "audience": AUD, "jwks_url": "https://idp/jwks"}
    a = _make(monkeypatch, identity={"proxy_jwt": pj}, requester="alice")
    a._verifier = verifier()  # the same settings, with a fake JWKS fetch
    try:
        out = _ask(a, _call("send_mail", to="bob", body="x"))
        link = _link(a)
        bad = urllib.request.Request(link, data=b"answer=approve", headers={HEADER: "x.y.z"})
        with pytest.raises(urllib.error.HTTPError):
            urllib.request.urlopen(bad, timeout=LIVE_S)  # noqa: S310 - local server
        good = urllib.request.Request(
            link,
            data=b"answer=approve",
            headers={HEADER: token(sub="bob"), "Sec-Fetch-Site": "same-origin"},
        )
        urllib.request.urlopen(good, timeout=LIVE_S).read()  # noqa: S310 - local server
        out["thread"].join(LIVE_S)
        assert out["answer"] is True
    finally:
        a.close()
    rec = next(r for r in a.sink.records if r["event"] == "approval_answered")
    assert rec["data"]["approved_by"] == "bob"


def test_connections_past_the_cap_are_closed_not_threaded(monkeypatch):
    import socket
    import time

    from agentsec.sandbox import approvers

    monkeypatch.setattr(approvers, "MAX_CONNECTIONS", 1, raising=False)
    a = _make(monkeypatch)
    try:
        with socket.create_connection(a.address, timeout=5) as stalled:
            stalled.sendall(b"GET /approval/x HTTP/1.1\r\n")  # half a request: holds its slot
            time.sleep(0.2)  # let the listener take it
            # The client waits 5 s at most; a threaded second connection gets its 404.
            try:
                out = _raw(a, b"GET /approval/x HTTP/1.1\r\nHost: x\r\n\r\n", wait=5.0)
            except (ConnectionResetError, ConnectionAbortedError):
                out = b""  # closed with the request unread: a reset is a refusal too
            assert status_lines(out) in ([], [b"503"])  # refused, never answered
    finally:
        a.close()


def test_trickling_clients_at_the_cap_do_not_lock_out_a_click(monkeypatch):
    # The socket timeout is per read: with the cap held by clients sending a byte every 0.4 s,
    # only a whole-request deadline (shortened to 1 s here) frees a slot for a real click.
    import socket
    import threading
    import time

    from agentsec.sandbox import approvers

    monkeypatch.setattr(approvers, "MAX_CONNECTIONS", 2)
    a = _make(monkeypatch)
    monkeypatch.setattr(a._server.RequestHandlerClass, "timeout", 1.0)
    stop = threading.Event()

    def trickle() -> None:
        with socket.create_connection(a.address, timeout=5) as s:
            for byte in b"GET /approval/x HTTP/1.1\r\n":  # 10.4 s at most
                if stop.wait(0.4):
                    return
                try:
                    s.send(bytes([byte]))
                except OSError:
                    return

    def click() -> list[bytes]:
        try:
            return status_lines(_raw(a, b"GET /approval/nope HTTP/1.1\r\nHost: x\r\n\r\n", 2.0))
        except OSError:
            return []  # closed with no answer, or a reset

    threads = [threading.Thread(target=trickle, daemon=True) for _ in range(2)]
    try:
        for t in threads:
            t.start()
        # Wait until the server holds both slots: a fixed sleep lost the race under -n auto load.
        full_by = time.monotonic() + 10
        while a._server.slots._value and time.monotonic() < full_by:
            time.sleep(0.01)
        assert not a._server.slots._value, "the trickling clients never took both slots"
        started = time.monotonic()
        first = click()
        got: list[bytes] = []
        while time.monotonic() - started < 1.0 + 2.0:  # the deadline plus a margin
            if (got := click()) == [b"404"]:
                break
            time.sleep(0.2)
        assert got == [b"404"], f"no answer to a click within 3 s; last: {got}"
        # Refused in the accept thread, which cannot drain: Windows may reset the 503 away.
        assert first in ([], [b"503"]), f"a click over the cap was answered: {first}"
    finally:
        stop.set()
        for t in threads:
            t.join(5)
        a.close()
