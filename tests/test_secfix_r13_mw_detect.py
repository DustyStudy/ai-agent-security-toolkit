"""Regressions for the round-13 middleware detection review: two-character assignment
operators (=>, :=, ?=, +=) and line-oriented .env values that hold '&', ',' or ';'."""

from __future__ import annotations

import json

import pytest

from agentsec.middleware import AuditLogger, MemorySink
from agentsec.middleware.dlp import DEFAULT_DLP
from agentsec.middleware.redact import redact_text
from agentsec.middleware.validators import OutputGuard
from tests.timing import cpu_budget

_PW = "Zq8!pLm2vX9r"


def _assert_hidden(text: str, secret: str) -> None:
    for raw in (False, True):
        redacted, findings = redact_text(text, raw=raw)
        assert findings, text
        assert secret not in redacted, redacted
    assert secret not in DEFAULT_DLP.scan(text, "output").text
    assert secret not in OutputGuard.default().process(text).text
    assert DEFAULT_DLP.scan_args({"content": text}, "Write").action == "block"


@pytest.mark.parametrize(
    "text",
    [
        f'password := "{_PW}"',  # Go
        f'token := "{_PW}"',
        f'client_secret := "{_PW}"',
        f"'db_password' => '{_PW}',",  # PHP / Laravel config
        f":password => '{_PW}'",  # Ruby
        f'password => "{_PW}"',  # Perl
        f"'api_key' => '{_PW}'",
        f"DB_PASSWORD ?= {_PW}",  # Makefile
        f"DB_PASSWORD += {_PW}",
        f"DB_PASSWORD := {_PW}",
        f"DB_PASSWORD ::= {_PW}",
        f"API_TOKEN:={_PW}",
    ],
)
def test_two_character_assignment_operators_are_caught(text):
    _assert_hidden(text, _PW)


@pytest.mark.parametrize(
    "text",
    [
        "const clean = tokens.map(token => token.trim());",
        "passwords.filter(password => password.length > 8)",
        "items.map(token=>token.trim())",
        'if password == "x":',
        'if password != "hunter22":',
    ],
)
def test_arrow_functions_and_comparisons_are_not_credentials(text):
    assert redact_text(text)[0] == text
    assert DEFAULT_DLP.scan_args({"content": text}, "Write").action is None


@pytest.mark.parametrize(
    ("text", "secrets"),
    [
        ("DB_PASSWORD=xY;9kQ2mZr7Lp\nAPI_KEY=Q&9kQ2mZr7Lpw", ["9kQ2mZr7Lp", "9kQ2mZr7Lpw"]),
        ("PASSWORD=ab,cdefgh12345", ["cdefgh12345"]),
        ("PASSWORD=9kQ2mZr7;Lp4x", ["9kQ2mZr7", ";Lp4x"]),
        ("export DB_PASSWORD='q'\nexport DB_PASSWORD=xY;9kQ2mZr7Lp", ["9kQ2mZr7Lp"]),
        ("environment:\n  - MYSQL_ROOT_PASSWORD=a&b9kQ2mZr7Lp", ["9kQ2mZr7Lp"]),
        ("db:\n  password: xY,9kQ2mZr7Lp\n", ["9kQ2mZr7Lp"]),
        ("AWS_SECRET_ACCESS_KEY=x;y9kQ2mZr7Lp4", ["9kQ2mZr7Lp4"]),
    ],
)
def test_line_assignment_value_runs_to_whitespace(text, secrets):
    for secret in secrets:
        _assert_hidden(text, secret)


@pytest.mark.parametrize(
    ("text", "kept"),
    [
        ("Server=db;Password=abcd1234;Database=app", ";Database=app"),
        ("GET https://x.example/cb?token=abcd1234&page=2", "&page=2"),
        ("conn: Host=h;Pwd=abcd1234;Port=5432", ";Port=5432"),
    ],
)
def test_field_separators_still_end_the_value_mid_line(text, kept):
    redacted, findings = redact_text(text)
    assert findings
    assert "abcd1234" not in redacted
    assert redacted.endswith(kept)


@pytest.mark.parametrize("text", ["bypass=x;y9kQ2mZr7Lp", "compass: a,b9kQ2mZr7Lp"])
def test_line_rule_keeps_the_key_boundary(text):
    assert redact_text(text)[0] == text


# Review of the round-13 fix: a '>'-led value, separators in the first 4 characters away from
# the line start (and in the audit log), and compound assignment operators.


@pytest.mark.parametrize(
    "text", [f"DB_PASSWORD=>{_PW}", f"api_key=>{_PW}", f"export DB_PASSWORD=>{_PW}"]
)
def test_line_value_starting_with_gt_is_caught(text):
    _assert_hidden(text, _PW)


_SPLIT = "xY;9kQ2mZr7Lp"


@pytest.mark.parametrize(
    "text",
    [
        f"ENV DB_PASSWORD={_SPLIT}",  # Dockerfile
        "ARG API_KEY=Q&9kQ2mZr7Lp",
        f"set DB_PASSWORD={_SPLIT}",  # Windows
        f"> DB_PASSWORD={_SPLIT}",  # markdown
        f"1. DB_PASSWORD={_SPLIT}",
        f"Set it with `DB_PASSWORD={_SPLIT}` first.",
        f'docker run -e "DB_PASSWORD={_SPLIT}" app',
        json.dumps({"content": f"DB_PASSWORD={_SPLIT}\nAPI_KEY=Q&9kQ2mZr7Lpw"}),
    ],
)
def test_separator_in_first_four_fails_closed_mid_line(text):
    _assert_hidden(text, "9kQ2mZr7Lp")


@pytest.mark.parametrize(
    "text",
    [
        "def f(token: str, x: int) -> None:",
        "conn: Host=h;Pwd=abc;Port=5432",
        "f({password:e,username:t})",
        "password <- getLine",  # Haskell bind, not R assignment
    ],
)
def test_fail_closed_fallback_skips_code_and_short_fields(text):
    assert redact_text(text)[0] == text
    assert DEFAULT_DLP.scan_args({"content": text}, "Write").action is None


def test_audit_log_redacts_json_text_tool_result():
    sink = MemorySink()
    text = json.dumps({"content": f"DB_PASSWORD={_SPLIT}\nAPI_KEY=Q&9kQ2mZr7Lpw"})
    AuditLogger(sink).log("tool_result", result=text)
    assert "9kQ2mZr7Lp" not in json.dumps(sink.records), sink.records


@pytest.mark.parametrize(
    "text",
    [
        f"@password ||= '{_PW}'",  # Ruby
        f"ENV['DB_PASSWORD'] ||= '{_PW}'",
        f"@api_key ||= '{_PW}'",
        f"password &&= '{_PW}'",  # JS
        f"$password .= '{_PW}';",  # PHP
        f'password <- "{_PW}"',  # R
        f'api_key <<- "{_PW}"',
        f'config["password"] = "{_PW}"',  # subscript
    ],
)
def test_compound_assignment_operators_are_caught(text):
    _assert_hidden(text, _PW)


@pytest.mark.parametrize("attack", ["pw=a;!" * 20_000, ("token=a;" + "!" * 50) * 3_000])
def test_fail_closed_fallback_stays_linear(attack):
    # 1.35 s CPU serially, about 4x under pytest -n auto: 5 keeps a 2x margin; quadratic takes minutes
    with cpu_budget(5.0):
        redact_text(attack)
