"""Regressions for review round 31 (RD-1): JSON inside JSON strings nested past ``_JSON_DEPTH``
was silently not decoded, so a secret hidden behind a \\u escape 5+ strings deep passed
scan_args and ssn_late. Past the cap, JSON still to decode now fails closed (scan_limit)."""

from __future__ import annotations

import json

import pytest

from agentsec.gateway.outbound import MAX_DECODE_LEVELS, labelled
from agentsec.middleware.dlp import (
    _JSON_DEPTH,
    _SSN_JSON_DEPTH,
    DEFAULT_DLP,
    DlpPolicy,
    ssn_late,
)

_P = "g" + "hp_"
_TOKEN = _P + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"  # built at runtime: trips gitleaks
_ESC = "\\" + "u0067"  # "g", JSON-escaped: only a decode shows the token


def _nested(inner: object, levels: int) -> str:
    s = json.dumps(inner)
    for _ in range(levels - 1):
        s = json.dumps({"k": s})
    return s


@pytest.mark.parametrize("levels", range(1, 8))
def test_escaped_token_at_any_json_depth_is_blocked(levels: int) -> None:
    s = _nested({"k": _TOKEN}, 1).replace("g", _ESC, 1)
    for _ in range(levels - 1):
        s = json.dumps({"k": s})
    result = DEFAULT_DLP.scan_args({"data": s}, "http_post")
    assert result.action == "block", (levels, result)
    want = "github_token" if levels <= _JSON_DEPTH else "scan_limit"
    assert want in {m.kind for m in result.matches}


@pytest.mark.parametrize("wrap", [lambda s: json.dumps([s]), lambda s: json.dumps({"k": [s]})])
def test_arrays_past_the_cap_fail_closed_too(wrap) -> None:
    s = json.dumps({"k": _TOKEN}).replace("g", _ESC, 1)
    for _ in range(_JSON_DEPTH):
        s = wrap(s)
    assert DEFAULT_DLP.scan_args({"data": s}, "http_post").action == "block"


def test_benign_json_at_the_cap_is_unchanged() -> None:
    s = _nested({"name": "report", "rows": [1, 2, 3]}, _JSON_DEPTH)
    assert DEFAULT_DLP.scan_args({"data": s}, "http_post").action is None


def test_text_that_only_looks_like_json_past_the_cap_is_read_as_text() -> None:
    # Not JSON: nothing to decode, at the cap or not; it is scanned as the text it is.
    s = json.dumps({"k": "{not json at all]"})  # the brace text sits past the cap
    for _ in range(_JSON_DEPTH - 1):
        s = json.dumps({"k": s})
    assert DEFAULT_DLP.scan_args({"data": s}, "http_post").action is None
    raw = s.replace("not json at all", _TOKEN)  # a raw token in that non-JSON text is found
    assert DEFAULT_DLP.scan_args({"data": raw}, "http_post").action == "block"


def test_ssn_past_the_json_cap_fails_closed() -> None:
    policy = DlpPolicy.from_dict({"categories": {"pii": {"upstream": "redact"}}})
    # As deep as the gateway decodes escapes (MAX_DECODE_LEVELS), so it never blocks a body
    # that gate forwards; past that, unread JSON fails closed.
    assert _SSN_JSON_DEPTH == MAX_DECODE_LEVELS
    shallow = {"arguments": _nested({"ssn": "345678901"}, _SSN_JSON_DEPTH)}
    assert [m.kind for m in labelled(shallow, policy)] == ["us_ssn"]
    deep = {"arguments": _nested({"ssn": "345678901"}, _SSN_JSON_DEPTH + 1)}
    assert [(m.kind, m.action) for m in labelled(deep, policy)] == [("scan_limit", "block")]
    benign = {"arguments": _nested({"name": "x"}, _SSN_JSON_DEPTH)}
    assert labelled(benign, policy) == []
    past = {"arguments": _nested({"name": "x"}, _SSN_JSON_DEPTH + 1)}
    assert [m.kind for m in labelled(past, policy)] == ["scan_limit"]  # unread: fail closed
    monitor = DlpPolicy.from_dict({})  # upstream defaults to monitor: nothing blocks
    assert monitor.strictest("upstream") == "monitor"
    assert list(ssn_late(monitor, deep)) == []
    assert list(ssn_late(policy, _nested({"name": "x"}, _JSON_DEPTH))) == []
