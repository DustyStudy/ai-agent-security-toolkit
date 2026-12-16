"""Holdback streaming: the window floor for credential rules, and CPU while release is stalled."""

from __future__ import annotations

import time

import pytest

from agentsec.gateway import ConfigError
from agentsec.gateway.holdback import Holdback
from agentsec.gateway.policyset import group_policy
from agentsec.middleware.dlp import DlpPolicy
from agentsec.middleware.validators import OutputGuard
from agentsec.sandbox.policy import Policy
from tests.test_gateway import call, chat, write_config
from tests.test_gateway_holdback import HOLDBACK, FakeStream, app_for, content, sse
from tests.timing import cpu_budget

VALUE = "".join(["Zq7", "#kP", "2vL", "m9x"])  # synthetic test value


@pytest.mark.parametrize("hold", [32, 128, 255])
def test_a_window_too_short_for_credential_context_is_a_config_error(tmp_path, hold):
    # rabbitmqctl's rule reads ~200 characters of context before a short value: a 32-character
    # window released the value before that context and the value were ever checked together.
    with pytest.raises(ConfigError, match="at least 256"):
        write_config(tmp_path, f"output:\n  stream_mode: holdback\n  holdback_chars: {hold}\n")
    with pytest.raises(ValueError, match="credentials or nhi"):
        group_policy("g", Policy(), stream_mode="holdback", holdback_chars=hold)


def test_a_short_window_is_fine_when_credentials_are_only_monitored():
    dlp = DlpPolicy.from_dict(
        {"categories": {"credentials": {"output": "monitor"}, "nhi": {"output": "monitor"}}}
    )
    group_policy("g", Policy(), stream_mode="holdback", holdback_chars=32, dlp=dlp)


def test_the_window_must_hold_the_longest_protected_string(tmp_path):
    # With DLP only monitored, a 32-character window streamed most of a 109-character
    # protected string before the final check saw it whole.
    quiet = DlpPolicy.from_dict(
        {"categories": {c: {"output": "monitor"} for c in ("credentials", "nhi", "pii")}}
    )
    prot = "Project-Nightjar-" + "QX7v" * 23
    assert len(prot) == 109
    with pytest.raises(ValueError, match="at least 256"):
        group_policy(
            "g", None, stream_mode="holdback", holdback_chars=32, protected=[prot], dlp=quiet
        )
    group_policy("g", None, stream_mode="holdback", holdback_chars=256, protected=[prot], dlp=quiet)
    group_policy("g", None, stream_mode="buffer", holdback_chars=32, protected=[prot], dlp=quiet)
    long = "P" * 300
    with pytest.raises(ValueError, match="at least 300"):
        group_policy("g", None, stream_mode="holdback", holdback_chars=299, protected=[long])
    group_policy("g", None, stream_mode="holdback", holdback_chars=300, protected=[long])
    with pytest.raises(ConfigError, match="at least 300"):
        write_config(
            tmp_path,
            f"output:\n  stream_mode: holdback\n  holdback_chars: 256\n  protected: [{long}]\n",
        )


@pytest.mark.parametrize(
    "text",
    [
        "Run: rabbitmqctl add_user " + "svc" * 40 + " " + VALUE + " ",
        "rabbitmqctl " + "-q " * 60 + "add_user " + "u" * 250 + " " + VALUE + " ",
    ],
)
def test_a_value_after_long_credential_context_is_never_streamed(tmp_path, text):
    text += "and then restart the broker service now. " * 20
    pieces = [text[i : i + 3] for i in range(0, len(text), 3)]
    app, _ = app_for(tmp_path, FakeStream(pieces), extra=HOLDBACK)
    status, body = call(app, body=chat(stream=True))
    events, done = sse(body)
    assert status == 200 and done
    assert VALUE not in content(events)


def test_a_stall_behind_an_open_bracket_does_not_rescan_every_chunk():
    # An unclosed "[" stalls release while "<a>" tags pile up: unclosed() walked every held tag
    # on every 3-character chunk, O(held^2 / chunk) CPU (26-125x buffer mode).
    hold = 2048
    guard = OutputGuard.default()
    body = "[" + "<a>" * ((8 * hold - 10) // 3)  # under the cap: never switches to buffering
    start = time.thread_time()
    guard.process(body)  # buffer mode: one check of the whole answer
    base = time.thread_time() - start
    held = Holdback(guard, hold)
    with cpu_budget(max(5 * base, 0.5), "vs buffer mode"):
        held.feed(body[0])
        for i in range(1, len(body), 3):
            held.feed(body[i : i + 3])
    assert not held.buffering and held.released == ""


def test_the_window_is_sized_by_the_matched_form_of_a_protected_string():
    # 200 precomposed "é" can stream as "e" + U+0301: 400 visible characters to match.
    prot = "\u00e9" * 200
    with pytest.raises(ValueError, match="at least 400"):
        group_policy("g", None, stream_mode="holdback", holdback_chars=256, protected=[prot])
    group_policy("g", None, stream_mode="holdback", holdback_chars=400, protected=[prot])
