"""Lane B pass 2: the outbound decoded pass reads HTML character references (&quot;, &#NN;,
&#xNN;, named entities), so a secret escaped with them is blocked before the upstream."""

from __future__ import annotations

import json

import pytest

from agentsec.gateway.outbound import escaped
from agentsec.middleware.dlp import DEFAULT_DLP
from tests.timing import cpu_budget

from .test_gateway import call, chat
from .test_gateway_outbound import app_for

AK = "AKIA" + "Q" * 16  # fake, AWS-key shaped
GH = "ghp_" + "a1B2c3D4e5" * 3 + "xYz9Q8"  # fake, GitHub-token shaped
PW = "Tr0ub4dor" + "-horse-77"

ESCAPED = {
    # A JSON string field of the chat request whose quotes are &quot;: the password rule
    # anchors on them.
    "quot": "{&quot;password&quot;: &quot;" + PW + "&quot;}",
    "decimal": "key AKIA&#81;" + "Q" * 15,
    "hex": "key AKIA&#x51;" + "Q" * 15,
    "named": "token ghp&lowbar;" + GH[4:],
    "json_then_html": "token ghp\\u0026#95;" + GH[4:],
}


@pytest.mark.parametrize("mode", ["redact", "block"])
@pytest.mark.parametrize("name", ESCAPED)
def test_html_escaped_secret_is_blocked(tmp_path, name, mode):
    app, up, sink = app_for(tmp_path, mode)
    status, _ = call(app, body=chat(ESCAPED[name]))
    assert status == 400 and up.requests == []  # blocked, not redacted and sent
    assert any(r["event"] == "gateway_outbound_blocked" for r in sink.records)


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
