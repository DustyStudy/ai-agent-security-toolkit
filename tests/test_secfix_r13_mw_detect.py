"""Regressions for the round-13 middleware detection review: two-character assignment
operators (=>, :=, ?=, +=) and line-oriented .env values that hold '&', ',' or ';'."""

from __future__ import annotations

import pytest

from agentsec.middleware.dlp import DEFAULT_DLP
from agentsec.middleware.redact import redact_text
from agentsec.middleware.validators import OutputGuard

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
