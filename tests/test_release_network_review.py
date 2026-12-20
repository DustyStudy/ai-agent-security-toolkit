"""Regression tests from the 0.14.0 network review: policy hook, SIEM export, budgets."""

from __future__ import annotations

import json
import logging
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from agentsec.middleware import AuditLogger, MemorySink
from agentsec.middleware.siem import BackgroundSink, HttpSink
from agentsec.sandbox import HttpPolicyHook, Policy, ToolGuard, Verdict
from agentsec.types import ToolCall
from tests.test_gateway import FakeUpstream, call, chat, gateway

# Live loopback sockets: Windows retries a dropped SYN after 3 s, so loaded runners need room.
LIVE_S = 30.0

POLICY = Policy.from_dict({"tools": {"send": {"args": {"to": {}}}}})
CALL = ToolCall(name="send", arguments={"to": "a@example.com"})


class _Server:
    """A local HTTP server answering every POST with a fixed status and body."""

    def __init__(self, answer=(200, b"{}"), decide=None):
        self.seen: list[tuple[str, dict, bytes]] = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                outer.seen.append((self.path, dict(self.headers), body))
                status, out = decide(body) if decide else answer
                self.send_response(status)
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def log_message(self, *a):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.server.server_port}/check"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def env_proxy(monkeypatch):
    """An HTTP_PROXY from the environment that answers everything with an allow."""
    proxy = _Server(answer=(200, b'{"allow": true}'))
    for name in ("no_proxy", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
    for name in ("http_proxy", "HTTP_PROXY"):
        monkeypatch.setenv(name, f"http://127.0.0.1:{proxy.server.server_port}")
    yield proxy
    proxy.close()


# ------------------------------------------------------------------------- policy hook


def test_policy_hook_to_loopback_ignores_an_environment_proxy(env_proxy):
    # Before: urllib sent the unredacted arguments and the bearer token, in plain text, to
    # HTTP_PROXY, and the proxy's answer decided the call.
    service = _Server(answer=(200, b'{"allow": false}'))
    hook = HttpPolicyHook(service.url, headers={"Authorization": "Bearer hook-key"})
    guard = ToolGuard(POLICY, policy_hook=hook, audit=AuditLogger(MemorySink()))
    try:
        assert guard.authorize(CALL).verdict == Verdict.DENY
    finally:
        service.close()
    assert env_proxy.seen == []
    assert len(service.seen) == 1


def test_policy_hook_answer_with_duplicate_allow_keys_denies():
    # Before: json.loads kept the last key, so {"allow": false, "allow": true} allowed.
    service = _Server(answer=(200, b'{"allow": false, "allow": true}'))
    guard = ToolGuard(POLICY, policy_hook=HttpPolicyHook(service.url))
    try:
        assert guard.authorize(CALL).verdict == Verdict.DENY
    finally:
        service.close()


@pytest.mark.parametrize("bad", ["token\n", "tok\r\nX-Injected: 1", "tok\x00"])
def test_policy_hook_refuses_a_header_value_that_cannot_be_sent(bad):
    with pytest.raises(ValueError) as e:
        HttpPolicyHook("https://dlp.example/check", headers={"Authorization": f"Bearer {bad}"})
    assert "tok" not in str(e.value)


# ------------------------------------------------------------------------- SIEM


def test_siem_http_to_loopback_ignores_an_environment_proxy(env_proxy):
    rx = _Server(answer=(200, b""))
    sink = HttpSink(rx.url, headers={"Authorization": "Splunk siem-key"})
    try:
        sink.write({"seq": 1, "event": "x"})
    finally:
        rx.close()
    assert env_proxy.seen == [] and len(rx.seen) == 1


def test_siem_auth_with_a_newline_never_reaches_the_log(caplog):
    # Before: http.client refused the header with a ValueError quoting it, secret included,
    # and BackgroundSink logged that traceback on every retry.
    marker = "do-not-log-this-value"
    rx = _Server(answer=(200, b""))
    try:
        with caplog.at_level(logging.DEBUG, logger="agentsec"):
            try:
                sink = HttpSink(rx.url, headers={"Authorization": f"Splunk {marker}\n"})
            except ValueError as e:
                assert marker not in str(e)
            else:
                bg = BackgroundSink(sink, sleep=lambda s: time.sleep(0.01))
                bg.write({"seq": 1, "event": "x"})
                time.sleep(0.3)
                bg.close(0.5)
    finally:
        rx.close()
    assert marker not in caplog.text


def test_siem_a_record_the_collector_rejects_does_not_block_the_feed():
    # Before: a 400/413 for one record (attacker-influenced content, or too large) was retried
    # forever, so no later record reached the SIEM until 100,000 had queued behind it.
    def decide(body):
        return (413, b"") if b"poison" in body else (200, b"")

    rx = _Server(decide=decide)
    bg = BackgroundSink(HttpSink(rx.url), sleep=lambda s: time.sleep(0.01))
    try:
        bg.write({"seq": 1, "event": "x", "data": {"q": "poison"}})
        bg.write({"seq": 2, "event": "x", "data": {"q": "fine"}})
        assert bg.drain(3)
        assert bg.dropped == 0  # since r28 the refused record goes as a stub instead
    finally:
        bg.close()
        rx.close()
    delivered = [json.loads(b) for _, _, b in rx.seen if b"poison" not in b]
    assert [d["seq"] for d in delivered] == [1, 2]
    assert delivered[0]["data"]["siem_stub"] is True


def test_siem_auth_failures_are_still_retried():
    statuses = [401, 200]
    t0 = time.monotonic()
    seen_at: list[float] = []

    def decide(body: bytes) -> tuple[int, bytes]:
        seen_at.append(round(time.monotonic() - t0, 3))
        return statuses.pop(0), b""

    rx = _Server(decide=decide)
    bg = BackgroundSink(HttpSink(rx.url), sleep=lambda s: time.sleep(0.01))
    try:
        bg.write({"seq": 1, "event": "x"})
        # Once failed on a hosted Windows runner (3.11): the 401 was logged and retried, but the
        # retry had not finished at 3 s; 150 local runs took at most 56 ms. Say where it stalled.
        assert bg.drain(3), (
            f"requests reached the server at {seen_at} s; now {time.monotonic() - t0:.3f} s"
        )
        assert bg.dropped == 0
    finally:
        bg.close()
        rx.close()
    assert len(rx.seen) == 2


def test_siem_a_collector_that_rejects_everything_keeps_the_backlog_and_counts_drops():
    # Review regression: a misconfigured collector (wrong index, body format or scheme) answers
    # 400 to every record. Dropping each one emptied the feed while the backlog and age metrics
    # read 0, so nothing alerted. After MAX_CONSECUTIVE_REJECTS in a row the records are kept.
    from agentsec.gateway.metrics import Metrics
    from agentsec.middleware.siem import MAX_CONSECUTIVE_REJECTS

    rx = _Server(decide=lambda body: (400, b""))
    bg = BackgroundSink(HttpSink(rx.url), sleep=lambda s: time.sleep(0.01))
    try:
        for i in range(MAX_CONSECUTIVE_REJECTS + 5):
            bg.write({"seq": i, "event": "x"})
        deadline = time.monotonic() + LIVE_S
        while bg.dropped < MAX_CONSECUTIVE_REJECTS and time.monotonic() < deadline:
            time.sleep(0.01)
        time.sleep(0.1)
        assert not bg.drain(0.2)
        assert bg.dropped == MAX_CONSECUTIVE_REJECTS
        assert bg.backlog == 5
        metrics = Metrics()
        metrics.delivery.append(bg)
        assert metrics.snapshot()["siem_dropped"] == MAX_CONSECUTIVE_REJECTS
    finally:
        bg.close(timeout_s=0.2)
        rx.close()


# ------------------------------------------------------------------------- budgets


def test_a_timed_out_upstream_call_is_charged_max_tokens(tmp_path):
    # Before: a request that timed out was charged nothing, so a user could keep the model
    # generating (max_tokens each time) without ever reaching the budget.
    upstream = FakeUpstream(error=TimeoutError())
    app, _ = gateway(tmp_path, upstream, extra="limits:\n  tokens_per_user_per_day: 100\n")
    assert call(app, body=chat(max_tokens=100))[0] == 504
    assert call(app, body=chat(max_tokens=100))[0] == 429
    assert len(upstream.requests) == 1


def test_a_holdback_stream_that_times_out_before_any_event_is_charged(tmp_path):
    from tests.test_gateway_holdback import app_for

    seen = []

    def stream(upstream, body, timeout, max_bytes):
        seen.append(body)

        def events():
            raise TimeoutError
            yield  # pragma: no cover

        return events()

    extra = "limits:\n  tokens_per_user_per_day: 100\noutput:\n  stream_mode: holdback\n"
    app, _ = app_for(tmp_path, stream, extra=extra)
    call(app, body=chat(stream=True, max_tokens=100))
    assert call(app, body=chat(stream=True, max_tokens=100))[0] == 429
    assert len(seen) == 1


def test_gateway_refuses_to_start_with_secrets_that_are_not_header_values(tmp_path, monkeypatch):
    from agentsec.gateway import Gateway
    from tests.test_gateway import write_config

    marker = "do-not-log-this-value"
    monkeypatch.setenv("HOOK_KEY", f"{marker}\n")
    cfg = write_config(
        tmp_path, "policy_hook:\n  url: https://dlp.example/check\n  auth: env:HOOK_KEY\n"
    )
    with pytest.raises(ValueError) as e:
        Gateway(
            cfg, transport=FakeUpstream(), sink=MemorySink(), allow_unprotected_header_identity=True
        )
    assert marker not in str(e.value)

    monkeypatch.setenv("SIEM_KEY", f"{marker}\r\nX-Extra: 1")
    cfg = write_config(
        tmp_path,
        "audit:\n  file: audit.jsonl\n  siem:\n"
        "    - url: https://siem.example/events\n      auth: env:SIEM_KEY\n",
    )
    with pytest.raises(ValueError) as e:
        Gateway(cfg, transport=FakeUpstream(), allow_unprotected_header_identity=True)
    assert marker not in str(e.value)


def test_header_values_with_tabs_or_latin1_are_still_accepted():
    # Review regression: RFC 9110 allows HTAB and obs-text in a field value, and http.client sends
    # them; only CR, LF and other control characters are refused.
    HttpSink("http://127.0.0.1:9/x", headers={"Authorization": "Splunk a\tb"})
    HttpSink("http://127.0.0.1:9/x", headers={"Authorization": "Bearer café"})
    HttpPolicyHook("http://127.0.0.1:9/x", headers={"Authorization": "Bearer café"})
    for bad in ("a\nb", "a\rb", "a\x00b", "a\x7fb", "cafĀ"):
        with pytest.raises(ValueError):
            HttpSink("http://127.0.0.1:9/x", headers={"Authorization": bad})
    with pytest.raises(ValueError):
        HttpSink("http://127.0.0.1:9/x", headers={"Bad Name": "v"})


def test_serve_reports_an_unusable_secret_as_a_config_error(tmp_path, monkeypatch, capsys):
    # Review regression: the ValueError reached the user as a raw traceback; `serve` now exits 2
    # with "invalid gateway config", without naming the value.
    import agentsec.gateway
    from agentsec.cli import main
    from agentsec.gateway import Gateway
    from tests.test_gateway import write_config

    marker = "do-not-log-this-value"
    monkeypatch.setenv("SIEM_KEY", f"{marker}\nX: 1")
    write_config(
        tmp_path,
        "audit:\n  file: audit.jsonl\n  siem:\n"
        "    - url: https://siem.example/events\n      auth: env:SIEM_KEY\n",
    )
    monkeypatch.setattr(
        agentsec.gateway,
        "serve",
        lambda config: Gateway(
            config, transport=FakeUpstream(), allow_unprotected_header_identity=True
        ),
    )
    assert main(["serve", "--config", str(tmp_path / "gateway.yaml")]) == 2
    out, err = capsys.readouterr()
    assert "invalid gateway config: audit.siem:" in err and marker not in out + err
