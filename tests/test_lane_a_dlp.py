"""DLP review fixes: deep JSON, keyed JSON strings, unwalked argument types, ReDoS probes."""

from __future__ import annotations

import json

from agentsec.middleware.dlp import DlpPolicy, ssn_late

TOK = "ghp" + "_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"


def test_json_past_parser_recursion_limit_fails_closed() -> None:
    esc = json.dumps(TOK).replace("ghp", "\\u0067hp")
    body = "[" * 3000 + esc + "]" * 3000
    r = DlpPolicy().scan_args({"url": "https://x.example/", "body": body}, "http_post")
    assert r.action == "block"
    assert [m.kind for m in r.matches] == ["scan_limit"]


def test_ssn_late_json_past_parser_recursion_limit_fails_closed() -> None:
    body = {"ssn": "[" * 3000 + "]" * 3000}
    policy = DlpPolicy.from_dict({"categories": {"pii": {"upstream": "redact"}}})
    assert [m.kind for _, m in ssn_late(policy, body)] == ["scan_limit"]
