"""r32: a long field between a {name, value} pair's keys no longer breaks the pairing."""

from __future__ import annotations

import json

import pytest

from agentsec.middleware import redact
from agentsec.middleware.dlp import DlpPolicy
from tests.timing import cpu_budget

PW = "DB_PASS" + "WORD"
S = "Xk9pQ2vLm7Rt" + "TAILSECRET" + "Zq9x"
PAD = "x" * 4100

TEXTS = [
    json.dumps({"name": PW, "description": PAD, "value": S}),
    json.dumps({"value": S, "description": PAD, "name": PW}),
    json.dumps([{"name": PW, "a": PAD, "b": PAD, "value": S}]),
]


@pytest.mark.parametrize("text", TEXTS)
def test_long_field_between_pair_redacted(text):
    out, findings = redact.redact_text(text)
    assert findings and S not in out


@pytest.mark.parametrize("text", TEXTS)
def test_long_field_between_pair_dlp(text):
    p = DlpPolicy()
    assert "block" in {m.action for m in p.scan_args({"env": text}, "deploy").matches}
    assert S not in p.scan(text, "output").text


def test_long_fields_stay_linear():
    text = ('{"name": "' + PW + '", "d": "' + "a" * 5000 + '", ') * 40
    with cpu_budget(10, "nv gap"):
        redact.redact_text(text)
