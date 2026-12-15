"""Holdback streaming: the window floor for credential rules, and CPU while release is stalled."""

from __future__ import annotations

import pytest

from agentsec.gateway import ConfigError
from agentsec.gateway.policyset import group_policy
from agentsec.middleware.dlp import DlpPolicy
from agentsec.sandbox.policy import Policy
from tests.test_gateway import call, chat, write_config
from tests.test_gateway_holdback import HOLDBACK, FakeStream, app_for, content, sse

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
