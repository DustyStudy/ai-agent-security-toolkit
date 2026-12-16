"""Lane B pass 2: a check that times out stops using CPU (checkpoint), and the gateway's
outbound DLP check has LiteLLM's deadline: 503 in enforce mode, forwarded in monitor mode."""

from __future__ import annotations

import contextvars
import threading
import time
from typing import Any

import pytest

import agentsec.gateway.app as gateway_app
from agentsec.gateway import ConfigError
from agentsec.gateway.config import GatewayConfig
from agentsec.integrations.litellm_policy import (
    CHECK_S_PER_CHAR,
    Checker,
    PluginConfig,
)
from agentsec.middleware.cancel import CANCEL, Cancelled, checkpoint
from tests.test_gateway import FakeUpstream, call, chat, gateway, write_config
from tests.test_litellm_policy import (
    _chat,
    _request,
    setup,  # noqa: F401  (fixture)
)
from tests.timing import BUDGET_SCALE

TINY = "limits:\n  dlp_check_timeout_s: 0.2\n  dlp_check_s_per_char: 0.000000001\n"


class Spin:
    """A check step that never finishes on its own: it loops on checkpoint() until cancelled."""

    def __init__(self) -> None:
        self.started = threading.Event()
        self.exited = threading.Event()
        self.exit_at = 0.0

    def __call__(self, *_: Any, **__: Any) -> Any:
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


@pytest.mark.parametrize("mode", ["enforce", "monitor"])
def test_gateway_dlp_check_past_its_deadline_stops(tmp_path, monkeypatch, mode):
    spin = Spin()
    monkeypatch.setattr(gateway_app, "labelled", spin)
    up = FakeUpstream()
    app, sink = gateway(tmp_path, up, extra=TINY, mode=mode)
    start = time.monotonic()
    status, body = call(app, body=chat("x" * 2000))
    assert spin.started.is_set()
    # The worker stopped looping within ~1 s of the 0.2 s deadline.
    assert spin.exited.is_set() and spin.exit_at - start < 0.2 + 1.0 * BUDGET_SCALE
    timeouts = [r for r in sink.records if r["event"] == "gateway_check_timeout"]
    assert len(timeouts) == 1 and timeouts[0]["data"]["enforced"] == (mode == "enforce")
    if mode == "enforce":
        assert status == 503 and body["error"]["code"] == "check_timeout"
        assert up.requests == []
    else:  # as LiteLLM's hooks: a monitor-mode timeout forwards the request unchanged
        assert status == 200 and len(up.requests) == 1
        assert up.requests[0]["messages"][0]["content"] == "x" * 2000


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
    # No patch: outbound.py's own checkpoints stop a 144k-char scan at the deadline.
    up = FakeUpstream()
    app, sink = gateway(tmp_path, up, extra=TINY)
    status, body = call(app, body=chat("lorem ipsum dolor " * 8_000))
    assert status == 503 and body["error"]["code"] == "check_timeout" and up.requests == []
