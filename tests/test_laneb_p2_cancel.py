"""Lane B pass 2: a check that times out stops using CPU (checkpoint), and the gateway's
outbound DLP check has LiteLLM's deadline: 503 in enforce mode, forwarded in monitor mode."""

from __future__ import annotations

import contextvars
import json
import threading
import time
from typing import Any

import pytest

import agentsec.gateway.app as gateway_app
from agentsec.gateway import ConfigError, Gateway, load_config
from agentsec.gateway.config import GatewayConfig
from agentsec.integrations.litellm_policy import (
    CHECK_S_PER_CHAR,
    Checker,
    PluginConfig,
)
from agentsec.middleware.audit import MemorySink
from agentsec.middleware.cancel import CANCEL, Cancelled, checkpoint
from tests.conftest import fake_aws_key
from tests.test_gateway import FakeUpstream, call, chat, gateway, write_config
from tests.test_litellm_policy import (
    WHO,
    _chat,
    _request,
    setup,  # noqa: F401  (fixture)
)
from tests.timing import BUDGET_SCALE

TINY = "limits:\n  dlp_check_timeout_s: 0.2\n  dlp_check_s_per_char: 0.000000001\n"
# The work before a Spin (the input screen, and for outbound the outbound screen/joined) is ~16 ms
# of CPU on a dev box, but a gen-2 GC on a noisy Windows runner can charge it the whole 0.2 s.
SPIN_TIMEOUT_S = 0.2 * BUDGET_SCALE
SPIN_LIMITS = TINY.replace("_timeout_s: 0.2", f"_timeout_s: {SPIN_TIMEOUT_S}")


class Spin:
    """A check step that never finishes on its own: it loops on checkpoint() until cancelled."""

    def __init__(self) -> None:
        self.started = threading.Event()
        self.exited = threading.Event()
        self.exit_at = self.first_at = 0.0

    def __call__(self, *_: Any, **__: Any) -> Any:
        if not self.started.is_set():
            self.first_at = time.monotonic()
        self.started.set()
        try:
            while True:
                checkpoint()
                sum(range(1000))  # CPU work between checkpoints, as a scan does
        finally:
            self.exit_at = time.monotonic()
            self.exited.set()


def test_checkpoint_raises_only_once_set():
    checkpoint()  # no CANCEL: nothing
    stop = threading.Event()
    token = CANCEL.set(stop)
    try:
        checkpoint()  # set but not fired
        stop.set()
        with pytest.raises(Cancelled):
            checkpoint()
    finally:
        CANCEL.reset(token)
    checkpoint()


def test_litellm_policy_keeps_its_names():
    from agentsec.integrations import litellm_policy

    assert litellm_policy.CANCEL is CANCEL and litellm_policy.Cancelled is Cancelled
    assert litellm_policy._live is checkpoint


def app_for(tmp_path, mode: str, on_secret: str = "off", timeout_s: float = 0.2):
    limits = TINY.replace("dlp_check_timeout_s: 0.2\n", f"dlp_check_timeout_s: {timeout_s}\n")
    write_config(tmp_path, limits, mode=mode)
    path = tmp_path / "gateway.yaml"
    if on_secret != "off":
        text = path.read_text().replace(
            "model: llama3.1:8b", f"model: llama3.1:8b\n    outbound: {{on_secret: {on_secret}}}"
        )
        path.write_text(text)
    up, sink = FakeUpstream(), MemorySink()
    return (
        Gateway(load_config(path), transport=up, sink=sink, allow_unprotected_header_identity=True),
        up,
        sink,
    )


SECRET = "key " + fake_aws_key() + " " + "pad " * 500


@pytest.mark.parametrize("mode", ["enforce", "monitor"])
@pytest.mark.parametrize("on_secret", ["block", "redact", "off"])
def test_gateway_outbound_timeout_follows_the_outbound_policy(
    tmp_path, monkeypatch, mode, on_secret
):
    """Not the group's mode: a secret outbound DLP would block or redact is never forwarded
    unchecked, even in a monitor group; where outbound only audits, the request goes on."""
    spin = Spin()
    monkeypatch.setattr(gateway_app.screening, "labelled", spin)  # inside the outbound screen
    app, up, sink = app_for(tmp_path, mode, on_secret, timeout_s=SPIN_TIMEOUT_S)
    start = time.monotonic()
    status, body = call(app, body=chat(SECRET))
    timeouts = [r["data"] for r in sink.records if r["event"] == "gateway_check_timeout"]
    assert spin.started.is_set(), (status, timeouts)  # else: deadline hit before the outbound spin
    # The worker stopped looping within ~1 s of the deadline.
    assert spin.exited.is_set()
    assert spin.exit_at - start < SPIN_TIMEOUT_S + 1.0 * BUDGET_SCALE
    closed = on_secret != "off"
    assert timeouts == [{"stage": "outbound", "upstream": "local", "enforced": closed}]
    if closed:
        assert status == 503 and body["error"]["code"] == "check_timeout"
        assert up.requests == []
    else:  # outbound would only have audited: forwarded unchanged, as LiteLLM's monitor mode
        assert status == 200 and len(up.requests) == 1
        assert up.requests[0]["messages"][0]["content"] == SECRET


@pytest.mark.parametrize("mode", ["enforce", "monitor"])
def test_gateway_input_screen_timeout_fails_closed(tmp_path, monkeypatch, mode):
    spin = Spin()
    monkeypatch.setattr(gateway_app.screening, "join_budget", spin)  # inside the input screen
    app, up, sink = app_for(tmp_path, mode)
    start = time.monotonic()
    status, body = call(app, body=chat("hello"))
    assert spin.exited.is_set() and spin.exit_at - start < 0.2 + 1.0 * BUDGET_SCALE
    assert status == 503 and body["error"]["code"] == "check_timeout" and up.requests == []
    timeouts = [r["data"] for r in sink.records if r["event"] == "gateway_check_timeout"]
    assert timeouts == [{"stage": "input", "upstream": "local", "enforced": True}]


def test_gateway_input_screen_checks_the_deadline(tmp_path, monkeypatch):
    """No patch inside the loop: the input screen's own checkpoint stops it."""
    real = gateway_app.InjectionScanner.scan

    def slow(self, text):
        end = time.thread_time() + 0.05  # CPU: the deadline counts the check's own CPU
        while time.thread_time() < end:
            pass
        return real(self, text)

    monkeypatch.setattr(gateway_app.InjectionScanner, "scan", slow)
    app, up, _ = app_for(tmp_path, "monitor")
    parts = [{"type": "text", "text": f"part {i} "} for i in range(40)]  # 40 x 0.05 s > 0.2 s
    start = time.monotonic()
    status, _ = call(app, body=chat(parts))
    assert status == 503 and up.requests == []
    assert time.monotonic() - start < 0.2 + 1.0 * BUDGET_SCALE


def test_litellm_monitor_mode_forwards_dlp_hits_anyway(setup):  # noqa: F811
    """Why the LiteLLM glue needs no outbound rule: in monitor mode a finished check returns no
    edits and raises nothing even with DLP set to block, so a timeout forwards nothing a
    finished check would not."""
    dlp = "categories:\n  credentials: {upstream: block}\n  nhi: {upstream: block}\n"
    checker = setup(dlp=dlp, agentsec_mode="monitor")
    assert not checker.enforce and checker.config.dlp.strictest("upstream") == "block"
    edits, _ = checker.check_request(_chat(SECRET), "acompletion", WHO)
    assert edits == []


def test_gateway_normal_request_is_unaffected(tmp_path):
    up = FakeUpstream()
    app, sink = gateway(tmp_path, up)
    status, _ = call(app, body=chat("def f(x):\n    return x + 1\n" * 2000))
    assert status == 200 and len(up.requests) == 1
    assert "gateway_check_timeout" not in [r["event"] for r in sink.records]


def test_gateway_deadline_defaults_match_litellm(tmp_path):
    cfg = write_config(tmp_path)
    assert cfg.dlp_check_timeout_s == PluginConfig.timeout_s == GatewayConfig.dlp_check_timeout_s
    assert cfg.dlp_check_s_per_char == CHECK_S_PER_CHAR


@pytest.mark.parametrize("key", ["dlp_check_timeout_s", "dlp_check_s_per_char"])
@pytest.mark.parametrize("value", ["0", "-1", ".inf", ".nan"])
def test_gateway_deadline_settings_are_validated(tmp_path, key, value):
    with pytest.raises(ConfigError, match=key):
        write_config(tmp_path, f"limits:\n  {key}: {value}\n")


def test_litellm_check_stops_once_cancelled(setup, monkeypatch):  # noqa: F811
    """The glue's mechanism without LiteLLM: a copied context with CANCEL set, the check in a
    worker thread, the Event set when the hook stops waiting."""
    checker = setup()
    spin = Spin()
    monkeypatch.setattr(Checker, "_upstream", spin)
    stop = threading.Event()
    ctx = contextvars.copy_context()
    ctx.run(CANCEL.set, stop)
    raised: list[BaseException] = []

    def job() -> None:
        try:
            ctx.run(_request, checker, _chat("y" * 200_000))
        except BaseException as e:  # noqa: BLE001
            raised.append(e)

    worker = threading.Thread(target=job, daemon=True)
    worker.start()
    assert spin.started.wait(10 * BUDGET_SCALE)
    stop.set()
    fired = time.monotonic()
    worker.join(1.0 * BUDGET_SCALE)
    assert not worker.is_alive() and spin.exit_at - fired < 1.0 * BUDGET_SCALE
    assert raised and isinstance(raised[0], Cancelled)


def test_litellm_hook_timeout_stops_the_worker(tmp_path, monkeypatch):
    pytest.importorskip("litellm.integrations.custom_guardrail")
    from agentsec.integrations.litellm import AgentsecGuardrail
    from tests.test_integration_litellm import _chat as _lchat
    from tests.test_integration_litellm import _http, _params, _pre

    spin = Spin()
    monkeypatch.setattr(Checker, "_upstream", spin)
    g = AgentsecGuardrail(**_params(tmp_path, agentsec_check_timeout_s=0.1))
    _http("internal_error", 500, _pre, g, _lchat("hi"))
    timed_out = time.monotonic()
    assert spin.started.is_set()
    assert spin.exited.wait(1.0 * BUDGET_SCALE)
    assert spin.exit_at - timed_out < 1.0 * BUDGET_SCALE


def test_gateway_real_scan_of_a_large_request_stops_at_its_deadline(tmp_path):
    # No patch: outbound.py's own checkpoints stop a 144k-char scan at the deadline. The scan
    # takes ~0.2 s of CPU, so a 0.2 s deadline was a coin flip; 0.02 s leaves a 10x margin.
    app, up, _ = app_for(tmp_path, "enforce", "block", timeout_s=0.02)
    status, body = call(app, body=chat("lorem ipsum dolor " * 8_000))
    assert status == 503 and body["error"]["code"] == "check_timeout" and up.requests == []


# ------------------------------------------------------------------ response-side checks


def _output_timeouts(sink):
    return [r["data"] for r in sink.records if r["event"] == "gateway_check_timeout"]


@pytest.mark.parametrize("mode", ["enforce", "monitor"])
def test_buffered_output_check_past_its_deadline(tmp_path, monkeypatch, mode):
    """A hostile upstream's answer gets the same deadline: withheld (503) where the output
    check acts, passed on unchanged where it only audits; the check thread stops either way."""
    from agentsec.middleware.validators import OutputGuard

    spin = Spin()
    monkeypatch.setattr(OutputGuard, "process", spin)
    answer = "model text " * 200
    app, _ = gateway(
        tmp_path,
        FakeUpstream({"role": "assistant", "content": answer}),
        extra=SPIN_LIMITS,
        mode=mode,
    )
    status, body = call(app, body=chat("hi"))
    # A slow runner can spend the budget before the output check is reached (then it never
    # runs) or answer before its thread first runs: once running, it stops in time.
    if spin.started.wait(1.0 * BUDGET_SCALE):
        assert spin.exited.wait(1.0 * BUDGET_SCALE)
        assert spin.exit_at - _started(spin) < SPIN_TIMEOUT_S + 1.0 * BUDGET_SCALE
    if mode == "enforce":
        assert status == 503 and body["error"]["code"] == "check_timeout"
    else:
        assert status == 200 and body["choices"][0]["message"]["content"] == answer


@pytest.mark.parametrize("mode", ["enforce", "monitor"])
def test_holdback_output_check_past_its_deadline(tmp_path, monkeypatch, mode):
    from agentsec.middleware.validators import OutputGuard
    from tests.test_gateway_holdback import HOLDBACK, FakeStream, content, sse, words

    spin = Spin()
    monkeypatch.setattr(OutputGuard, "process", spin)
    pieces = words(300)
    app, sink = gateway_holdback(tmp_path, FakeStream(pieces), HOLDBACK + SPIN_LIMITS, mode)
    status, body = call(app, body=chat(stream=True))
    # A slow runner can spend the budget before the output check is reached (then it never
    # runs) or answer before its thread first runs: once running, it stops in time.
    if spin.started.wait(1.0 * BUDGET_SCALE):
        assert spin.exited.wait(1.0 * BUDGET_SCALE)
        assert spin.exit_at - _started(spin) < SPIN_TIMEOUT_S + 1.0 * BUDGET_SCALE
    assert _output_timeouts(sink) == [{"stage": "output", "enforced": mode == "enforce"}]
    if mode == "enforce":  # before any text was released: a plain 503
        assert status == 503 and body["error"]["code"] == "check_timeout"
    else:
        events, done = sse(body)
        assert status == 200 and done and content(events) == "".join(pieces)


def test_holdback_budget_does_not_reset_per_chunk(tmp_path, monkeypatch):
    """Each window check alone stays under the deadline; together they pass it."""
    from agentsec.middleware.validators import OutputGuard
    from tests.test_gateway_holdback import HOLDBACK, FakeStream

    real = OutputGuard.process

    def slow(self, text):
        time.sleep(0.03)
        checkpoint()  # as validators.py's own checkpoints will
        return real(self, text)

    monkeypatch.setattr(OutputGuard, "process", slow)
    app, sink = gateway_holdback(
        tmp_path, FakeStream(words_(400)), HOLDBACK + SPIN_LIMITS, "enforce"
    )
    status, body = call(app, body=chat(stream=True))
    assert _output_timeouts(sink) == [{"stage": "output", "enforced": True}]
    assert "check_timeout" in json.dumps(body)


def gateway_holdback(tmp_path, stream, extra, mode):
    from tests.test_gateway_holdback import app_for as holdback_app

    return holdback_app(tmp_path, stream, extra=extra, mode=mode)


def words_(n):
    return [f"streamed word{i} " for i in range(n)]


def _started(spin):
    return spin.first_at
