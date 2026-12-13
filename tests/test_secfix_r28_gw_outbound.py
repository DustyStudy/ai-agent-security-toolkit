"""Outbound DLP reads strings with their escapes decoded: a serializer's escapes (PHP's
backslash-slash, .NET's backslash-u) must not carry a secret past ``on_secret: block``."""

from __future__ import annotations

import copy
import json
import time

import pytest

from agentsec.gateway.outbound import MAX_DECODE_LEVELS, escaped, screen, upstream_policy
from agentsec.middleware.dlp import DlpPolicy

from .test_gateway import call
from .test_gateway_outbound import _tool_call, app_for

PW = "S3cretPassw0rd"
DB_URL = "postgres" + "://app:" + PW + "@db.internal:5432/app"
HOOK = "https://hooks.slack.com/services/" + "T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX"
GH = "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789"


def _php(obj):
    return json.dumps(obj).replace("/", "\\/")


def _u(text):
    return "".join(f"\\u{ord(c):04x}" for c in text)


def _nested(text, levels):
    for _ in range(levels - 1):
        text = json.dumps({"r": text})
    return text


def _tool_result(content):
    return {
        "model": "local",
        "messages": [
            {"role": "user", "content": "check the config"},
            {"role": "assistant", "content": None, "tool_calls": [_tool_call('{"q": "cfg"}')]},
            {"role": "tool", "tool_call_id": "c1", "content": content},
        ],
    }


def _tool_args(args):
    return {
        "model": "local",
        "messages": [
            {"role": "user", "content": "a"},
            {"role": "assistant", "content": None, "tool_calls": [_tool_call(args)]},
            {"role": "tool", "tool_call_id": "c1", "content": "ok"},
            {"role": "user", "content": "b"},
        ],
    }


BLOCKED = {
    "php_db_url": _tool_result(_php({"db": DB_URL})),
    "php_slack_hook": _tool_result(_php({"notify": HOOK})),
    "u_escaped_token_in_args": _tool_args('{"q": "' + _u(GH) + '"}'),
    "u_escaped_json_result": _tool_result('{"v": "' + _u(GH) + '"}'),
    "nested_5_levels": _tool_result(_nested('{"v": "' + _u(GH) + '"}', 5)),
    "php_slashes_in_plain_text": _tool_result("conn " + DB_URL.replace("/", "\\/")),
    "python_hex_escapes": _tool_result("conn " + DB_URL.replace("/", "\\x2f")),
    "escaped_backslash_then_slash": _tool_result("conn " + DB_URL.replace("/", "\\u005c/")),
    "upper_hex_u": _tool_result('{"v": "' + _u(GH).upper().replace("\\U", "\\u") + '"}'),
    "user_text_part": {
        "model": "local",
        "messages": [{"role": "user", "content": [{"type": "text", "text": _u(GH)}]}],
    },
}


@pytest.mark.parametrize("mode", ["block", "redact"])
@pytest.mark.parametrize("case", BLOCKED)
def test_escaped_secret_never_reaches_the_upstream(tmp_path, case, mode):
    app, up, sink = app_for(tmp_path, mode)
    status, _ = call(app, body=copy.deepcopy(BLOCKED[case]))
    assert status == 400 and up.requests == []
    assert any(r["event"] == "gateway_outbound_blocked" for r in sink.records)
    dump = json.dumps(sink.records)
    assert PW not in dump and GH not in dump


BENIGN = {
    "windows_path": _tool_result("saved to C:\\new\\table\\x.txt"),
    "json_with_escapes": _tool_result(json.dumps({"msg": 'he said "hi"\n', "url": "a/b/c"})),
    "php_plain_url": _tool_result(_php({"url": "https://example.com/a/b"})),
    "deep_nesting": _tool_result(_nested(json.dumps({"x": 'a"b'}), MAX_DECODE_LEVELS)),
}


@pytest.mark.parametrize("case", BENIGN)
def test_benign_escapes_still_forwarded_unchanged(tmp_path, case):
    app, up, _ = app_for(tmp_path, "block")
    body = copy.deepcopy(BENIGN[case])
    status, _ = call(app, body=copy.deepcopy(body))
    assert status == 200 and len(up.requests) == 1
    assert up.requests[0]["messages"][-1]["content"] == body["messages"][-1]["content"]


def test_escapes_past_the_decode_limit_block(tmp_path):
    app, up, _ = app_for(tmp_path, "block")
    status, _ = call(app, body=_tool_result(_nested(_php({"db": DB_URL}), MAX_DECODE_LEVELS + 2)))
    assert status == 400 and up.requests == []


def test_monitor_policy_does_not_block_on_the_decode_limit():
    policy = DlpPolicy()  # upstream is monitor-only by default
    text = "\\u005c" + "u005c" * 20
    assert escaped(text, "p", policy, set()) == []


def test_raw_block_match_is_not_counted_twice():
    policy = DlpPolicy()
    found: set[tuple[str, str, str]] = set()
    hits = escaped(_php({"db": DB_URL}), "p", policy, found)
    assert len(hits) == 1 and hits[0].location == "p.(decoded)"
    assert escaped(_php({"db": DB_URL}), "p", policy, found) == []


@pytest.mark.parametrize(
    "make",
    [
        lambda n: "\\u005c" + "u005c" * (n // 5),  # one escape decoded per level
        lambda n: "\\" * n,  # halves each level
        lambda n: "\\/" * (n // 2),
        lambda n: ("\\u0067hp_" + "a" * 30 + " ") * (n // 41),
    ],
)
def test_adversarial_escapes_stay_fast(make):
    # Linear: 4x the text costs about 4x (quadratic would be about 16x). A wall-clock bound
    # alone failed on loaded CI runners; the ratio holds on any machine.
    policy = DlpPolicy()

    def cost(chars):
        text = make(chars)
        start = time.perf_counter()
        escaped(text, "p", policy, set())
        return time.perf_counter() - start

    small, big = cost(50_000), cost(200_000)
    assert big < 8 * small + 0.5, (small, big)
    assert big < 15  # about 1 s here; a pathological slowdown still fails


def test_escaped_secret_in_a_key_blocks():
    policy = upstream_policy(DlpPolicy(), "block", "off")
    hits = []
    screen({DB_URL.replace("/", "\\/"): 1}, "request", policy, hits, set())
    assert [(h.kind, h.action) for h in hits if h.location == "request.<key>.(decoded)"] == [
        ("url_credentials", "block")
    ]
