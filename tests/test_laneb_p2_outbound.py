"""Lane B pass 2: the outbound decoded pass reads HTML character references (&quot;, &#NN;,
&#xNN;, named entities), so a secret escaped with them is blocked before the upstream."""

from __future__ import annotations

import json

import pytest

from agentsec.gateway.outbound import escaped
from agentsec.integrations.litellm_policy import Blocked, apply_edits
from agentsec.middleware.dlp import DEFAULT_DLP
from tests import test_r36_litellm as r36
from tests.timing import cpu_budget

from .test_gateway import call, chat
from .test_gateway_outbound import app_for

AK = "AKIA" + "Q" * 16  # fake, AWS-key shaped
GH = "ghp_" + "a1B2c3D4e5" * 3 + "xYz9Q8"  # fake, GitHub-token shaped
PW = "Tr0ub4dor" + "-horse-77"
WHO, _chat, make = r36.WHO, r36._chat, r36.make  # make: a fixture

ESCAPED = {
    # A JSON string field of the chat request whose quotes are &quot;: the password rule
    # anchors on them.
    "quot": "{&quot;password&quot;: &quot;" + PW + "&quot;}",
    "decimal": "key AKIA&#81;" + "Q" * 15,
    "hex": "key AKIA&#x51;" + "Q" * 15,
    "named": "token ghp&lowbar;" + GH[4:],
    "json_then_html": "token ghp\\u0026#95;" + GH[4:],
}
# The part of each secret that must not reach the upstream.
SECRET = {
    "quot": PW,
    "decimal": "Q" * 15,
    "hex": "Q" * 15,
    "named": GH[4:],
    "json_then_html": GH[4:],
}


@pytest.mark.parametrize("mode", ["redact", "block"])
@pytest.mark.parametrize("name", ESCAPED)
def test_html_escaped_secret_is_blocked(tmp_path, name, mode):
    # Block mode blocks. Redact mode may redact it in place (DLP reads character references
    # since lane A pass 3) or block it: either way no part of the value goes upstream.
    app, up, sink = app_for(tmp_path, mode)
    status, _ = call(app, body=chat(ESCAPED[name]))
    events = {r["event"] for r in sink.records}
    if mode == "block" or status != 200:
        assert status == 400 and up.requests == []
        assert "gateway_outbound_blocked" in events
    else:
        assert len(up.requests) == 1 and SECRET[name] not in json.dumps(up.requests, default=str)
        assert "gateway_outbound_redacted" in events


def test_html_escaped_secret_split_across_parts_is_blocked(tmp_path):
    app, up, _ = app_for(tmp_path, "redact")
    parts = [{"type": "text", "text": t} for t in ("key AKIA&#8", "1;" + "Q" * 15)]
    status, _ = call(app, body=chat(parts))
    assert status == 400 and up.requests == []


@pytest.mark.parametrize(
    "text",
    [
        "Tom &amp; Jerry &lt;3 each other, R&amp;D said a &lt; b &gt; c",
        "if (a &amp;&amp; b) return &quot;ok&quot;; &#169; 2026 &copy;",
    ],
)
def test_ordinary_entities_pass(tmp_path, text):
    app, up, _ = app_for(tmp_path, "block")
    status, _ = call(app, body=chat(text))
    assert status == 200 and len(up.requests) == 1
    assert up.requests[0]["messages"][0]["content"] == text


@pytest.mark.parametrize(
    ("text", "redacted"),
    [("token ghp&lowbar;" + GH[4:], True), ("token ghp\\u005f" + GH[4:], False)],
    ids=["html-reference", "json-escape"],
)
def test_redact_mode_redacts_a_referenced_secret_but_blocks_a_json_escaped_one(
    tmp_path, text, redacted
):
    # DLP reads HTML character references, so redact mode removes the value in place. A value
    # found only with JSON string escapes decoded cannot be cut out of the raw text: blocked.
    app, up, sink = app_for(tmp_path, "redact")
    status, _ = call(app, body=chat(text))
    assert GH[4:] not in json.dumps(up.requests, default=str)
    events = {r["event"] for r in sink.records}
    if redacted:
        assert status == 200 and "gateway_outbound_redacted" in events
    else:
        assert status == 400 and up.requests == [] and "gateway_outbound_blocked" in events


def test_plain_quoted_secret_is_still_redacted(tmp_path):
    app, up, _ = app_for(tmp_path, "redact")
    status, _ = call(app, body=chat("key &quot;" + AK + "&quot;"))
    assert status == 200 and AK not in json.dumps(up.requests)


def test_dense_references_stay_linear():
    # 200k chars of references and string escapes through the decoded pass (both HTML views):
    # about 3s CPU here (1.5s before the HTML views), linear from 50k up; a quadratic decode
    # would take minutes. Budget 8s (x BUDGET_SCALE): over 2.5x margin before the scale.
    text = ("&amp;&#95;&lowbar;\\u0026" * 9000)[:200_000]
    with cpu_budget(8, "200k HTML references"):
        hits = escaped(text, "request", DEFAULT_DLP, set())
    assert hits == []


# ------------------------------------------------- LiteLLM: request DLP, same decoded pass
def _dlp(mode):
    return f"categories:\n  credentials: {{upstream: {mode}}}\n  nhi: {{upstream: {mode}}}\n"


@pytest.mark.parametrize("mode", ["redact", "block"])
@pytest.mark.parametrize("name", ESCAPED)
def test_litellm_html_escaped_secret_is_blocked(make, name, mode):
    # As for the gateway: block mode blocks; redact mode blocks or edits the value out.
    data = _chat([{"role": "user", "content": ESCAPED[name]}])
    try:
        apply_edits(data, make(_dlp(mode)).check_request(data, "acompletion", WHO)[0])
    except Blocked as exc:
        assert exc.code == "dlp_input"
    else:
        assert mode == "redact" and SECRET[name] not in json.dumps(data)


def test_litellm_html_escaped_secret_split_across_parts_is_blocked(make):
    parts = [{"type": "text", "text": t} for t in ("key AKIA&#8", "1;" + "Q" * 15)]
    with pytest.raises(Blocked):
        make(_dlp("redact")).check_request(
            _chat([{"role": "user", "content": parts}]), "acompletion", WHO
        )


def test_litellm_ordinary_entities_pass(make):
    text = "Tom &amp; Jerry &lt;3, R&amp;D: a &lt; b &gt; c &quot;ok&quot; &#169; &copy;"
    data = _chat([{"role": "user", "content": text}])
    make(_dlp("block")).check_request(data, "acompletion", WHO)
    assert data["messages"][0]["content"] == text
