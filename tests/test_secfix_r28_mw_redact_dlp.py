"""Round 28: DLP and text redaction gaps.

[10]/[24] a "$word" password was read as a variable reference; [11] Markdown or HTML markup
between a credential label and its value; [13] {"name": ..., "value": ...} credential objects;
[14] a value starting with the redaction placeholder; [30] plain on-disk credential formats.
"""

from __future__ import annotations

import json

import pytest

from agentsec.middleware.dlp import DEFAULT_DLP
from agentsec.middleware.redact import find_sensitive, redact_text
from agentsec.middleware.validators import OutputGuard
from tests.timing import cpu_budget

# A 200k-char YAML/table scan in test_yaml_list_and_table_rules_stay_linear: ~0.6-1.4 s CPU
# alone, up to ~6.1 s under pytest -n auto (24 workers); 6.5 s (x BUDGET_SCALE) keeps a 2x
# margin and the quadratic form took 21-34 s alone.
_LINEAR = 6.5

PW = "Sup3rS3cretPw"
HEX = "9f8e7d6c5b4a39281706f5e4d3c2b1a0"
D = "$"  # keeps the shell-variable shapes below out of any secret scanner's way


def _leaks(text: str, secret: str) -> list[str]:
    """The surfaces that let ``secret`` through: output, audit and tool_args."""
    leaks = []
    if secret in OutputGuard.default().process(text).text:
        leaks.append("output")
    if secret in redact_text(text, raw=True)[0]:
        leaks.append("audit")
    if DEFAULT_DLP.scan_args({"cmd": text}, "shell").action != "block":
        leaks.append("tool_args")
    return leaks


CASES = [
    # [10] DLP's own reference test took any "$word"
    ("DB_PASSWORD=" + D + "uperS3cretPw", D + "uperS3cretPw"),
    ('config = {"password": "' + D + 'ecretPass2024"}', D + "ecretPass2024"),
    ("postgres://app:" + D + "uperS3cretPw@db:5432/x", D + "uperS3cretPw"),
    ("mysql -u root --password=" + D + "uperS3cretPw", D + "uperS3cretPw"),
    # [24] _NO_VALUE cleared any "$word"
    ("password: " + D + "Summer2024!", D + "Summer2024"),
    ("Server=db;User Id=sa;Password=" + D + "Summer2024;", D + "Summer2024"),
    ("[client]\npassword=" + D + "Summer2024", D + "Summer2024"),
    ("client_secret: " + D + "xK9mQ2vL8pR4tW7z", D + "xK9mQ2vL8pR4tW7z"),
    ("api_key = " + D + "xK9mQ2vL8pR4tW7zA1b2C3d4", D + "xK9mQ2vL8pR4tW7zA1b2C3d4"),
    ("DB_PASSWORD=" + D + "(echo Pr0dPa55)", "Pr0dPa55"),
    ("password: " + D + "(printf " + PW + ")", PW),
    # [11] markup between label and value
    ("**Password:** " + PW, PW),
    ("**Password**: " + PW, PW),
    ("__Password:__ " + PW, PW),
    ("*Password:* " + PW, PW),
    ("***Password:*** " + PW, PW),
    ("**Password:**\n" + PW, PW),
    ("`DB_PASSWORD` = `" + PW + "`", PW),
    ("**API token:** " + HEX, HEX),
    ("**Client secret:** " + HEX, HEX),
    ("<b>Password:</b> " + PW, PW),
    ("<strong>Password:</strong> " + PW, PW),
    ("| Password | " + PW + " |", PW),
    ("| **DB password** | `" + PW + "` |", PW),
    ("| user | bob |\n| password | " + PW + " |", PW),
    ("<td>Password</td><td>" + PW + "</td>", PW),
    # [14] a placeholder prefix
    ("DB_PASSWORD=[REDACTED:x]" + PW, PW),
    ("DB_PASSWORD=[REDACTED:x]." + PW, PW),
    ("DB_PASSWORD=[REDACTED:x]," + PW, PW),
    ("DB_PASSWORD=[REDACTED:x]**" + PW, PW),
    ("DB_PASSWORD=[REDACTED:x][REDACTED:y]" + PW, PW),
    ("postgres://app:[REDACTED:x]" + PW + "@db/x", PW),
    ("Authorization: Bearer [REDACTED:x]9f8e7d6c5b4a3928", "9f8e7d6c5b4a3928"),
    ("Authorization: Bearer [REDACTED:x][REDACTED:y]9f8e7d6c5b4a3928", "9f8e7d6c5b4a3928"),
    ("Cookie: [REDACTED:x]sid=9f8e7d6c5b4a3928", "9f8e7d6c5b4a3928"),
    # [13] name/value objects as text
    ('{"name": "Authorization", "value": "Basic YWRtaW46U3VwM3JTM2NyZXRQdw=="}', "YWRtaW46"),
    ('{\\"name\\": \\"Authorization\\", \\"value\\": \\"Token 9f8e7d6c5b4a3928\\"}', "9f8e7d6c"),
    ('[{"name": "Cookie", "value": "sessionid=9f8e7d6c5b4a3928"}]', "9f8e7d6c"),
    ("{'name': 'DB_PASSWORD', 'value': '" + PW + "'}", PW),
    ('{"Name": "/prod/db/password", "Type": "SecureString", "Value": "' + PW + '"}', PW),
    ("env:\n- name: DB_PASSWORD\n  value: " + PW, PW),
    # [30] on-disk formats
    ("<server><id>r</id><username>u</username><password>" + PW + "</password></server>", PW),
    ("<password><![CDATA[" + PW + "]]></password>", PW),
    ("machine api.x.test login bob password " + PW, PW),
    ("machine h\n  login bob\n  password " + PW, PW),
    ("db.x.test:5432:*:bob:" + PW, PW),
    ("*:*:*:postgres:" + PW, PW),
    ("CREATE USER bob IDENTIFIED BY '" + PW + "';", PW),
    ("CREATE USER 'bob'@'%' IDENTIFIED WITH mysql_native_password BY '" + PW + "';", PW),
    ("CREATE ROLE bob WITH LOGIN PASSWORD '" + PW + "';", PW),
    ("ALTER USER bob WITH PASSWORD '" + PW + "';", PW),
    ("password:\n  - " + PW, PW),
    ("password:\n- " + PW, PW),
]


@pytest.mark.parametrize(("text", "secret"), CASES)
def test_credential_withheld_on_every_surface(text: str, secret: str) -> None:
    assert _leaks(text, secret) == []


@pytest.mark.parametrize("value", [D + "uperS3cretPw", D + "Summer2024!", "%Pa55word%"])
def test_dollar_password_under_a_key_is_blocked(value: str) -> None:
    assert DEFAULT_DLP.scan_args({"password": value}, "http").action == "block"
    assert DEFAULT_DLP.scan(json.dumps({"password": value}), "upstream").matches


@pytest.mark.parametrize(
    "args",
    [
        {"headers": [{"name": "Authorization", "value": "Basic YWRtaW46U3VwM3JTM2NyZXRQdw=="}]},
        {"h": [{"name": "Cookie", "value": "sessionid=9f8e7d6c5b4a3928"}]},
        {"h": [{"key": "Authorization", "value": "Token 9f8e7d6c5b4a3928"}]},
        {"env": [{"name": "DB_PASSWORD", "value": PW}]},
        {"Name": "/prod/db/password", "Value": PW, "Type": "SecureString"},
    ],
)
def test_name_value_objects(args: dict) -> None:
    assert DEFAULT_DLP.scan_args(args, "http").action == "block"
    text = json.dumps(args)
    assert DEFAULT_DLP.scan(text, "tool_results").action is not None
    assert redact_text(text, raw=True)[0] != text


@pytest.mark.parametrize(
    "text",
    [
        "echo " + D + "HOME",
        "DB_PASSWORD=" + D + "DB_PASSWORD",
        "password=" + D + "{DB_PASSWORD}",
        "token: " + D + "{{ secrets.X }}",
        "DB_PASSWORD=" + D + "(cat /run/secrets/db)",
        "**Note:** see docs",
        "| Name | Value |",
        "| Password | Required |",
        "| Field | Type |\n| password | string |",
        "cat log | grep password | head",
        "the <token> goes in <b>here</b> later",
        "time 12:30:45:00:11",
        "machine learning default login page",
        "create user flow with password reset",
        "env:\n- name: DB_PASSWORD\n  valueFrom:\n    secretKeyRef: {name: x}",
        '{"name": "Authorization", "value": "Bearer ' + D + 'TOKEN"}',
        '{"name": "password", "type": "string", "required": true}',
        "password = get_password()",
    ],
)
def test_benign_text_untouched(text: str) -> None:
    assert redact_text(text, raw=True)[0] == text
    assert OutputGuard.default().process(text).text == text
    assert DEFAULT_DLP.scan_args({"cmd": text}, "shell").action is None


@pytest.mark.parametrize(
    "args",
    [
        {"password": D + "DB_PASSWORD"},
        {"password": D + "{pw}"},
        {"password": "%DB_PASS%"},
        {"h": [{"name": "Accept", "value": "application/json"}]},
        {"name": "password", "type": "string"},
    ],
)
def test_benign_args_pass(args: dict) -> None:
    assert DEFAULT_DLP.scan_args(args, "http").action is None


@pytest.mark.parametrize(
    "text",
    [
        "DB_PASSWORD=" + PW + ";x",
        "**Password:** " + PW,
        "| Password | " + PW + " |",
        "postgres://app:" + PW + "@db/x",
        "Authorization: Bearer 9f8e7d6c5b4a3928",
        "Cookie: sid=9f8e7d6c5b4a3928",
        '{"name": "Authorization", "value": "Basic YWRtaW46U3VwM3JTM2NyZXRQdw=="}',
        "<password>" + PW + "</password>",
        "machine h login u password " + PW,
        "h:5432:d:u:" + PW,
        "CREATE USER u IDENTIFIED BY '" + PW + "';",
        "password:\n  - " + PW,
        "env:\n- name: DB_PASSWORD\n  value: " + PW,
    ],
)
def test_redaction_is_idempotent(text: str) -> None:
    once = redact_text(text, raw=True)[0]
    assert PW not in once and "YWRt" not in once and "9f8e" not in once
    assert redact_text(once, raw=True)[0] == once
    assert OutputGuard.default().process(once).text == once


@pytest.mark.parametrize(
    "text",
    [
        "Password:" + "*" * 200_000,
        "Password:** " * 16_000,
        "| password |" * 16_000,
        "| a | b | c | d | e | f | g | h | i password |\n" * 4_000,
        "password=[REDACTED:x]" * 9_000,
        '{"name": "password"' + ', "a": "b"' * 20_000,
        "<password>" + "a" * 200_000,
        "machine h login u " * 11_000,
        "h:5432:d:u:\n" * 16_000,
        "create user x password " * 8_000,
        "password:\n" * 20_000,
        "DB_PASSWORD=" + D + "(echo " * 10_000,
    ],
)
def test_new_rules_stay_linear(text: str) -> None:
    with cpu_budget(6.0):
        find_sensitive(text, max_scan_chars=len(text))
        # The whole rule set (about 1s on 200K adversarial characters before this round).


# Pre-merge review B1: a comment after the key was rescanned per key (quadratic).
@pytest.mark.parametrize(
    "text",
    [
        "password: #" * 18_181,
        "token: #" * 25_000,
        "password:#" * 20_000,
        "password: | #" * 15_000,
        "password:\n- " * 16_000,
        "password: #" + "a" * 200_000,
        "Password</td><td>" * 12_000,
        "<td>Password</td><td>" + "a" * 200_000,
    ],
)
def test_yaml_list_and_table_rules_stay_linear(text):
    text = text[:200_000]
    with cpu_budget(_LINEAR):
        find_sensitive(text, max_scan_chars=len(text))


# Pre-merge review B2: prose under a credential label is not a value.
@pytest.mark.parametrize(
    "text",
    [
        "Password:\n- at least 12 characters\n- one digit",
        "Token:\n- expires after 1 hour\n- refresh with /auth",
        "<td>Password</td><td>Must be 12 chars</td>",
        "Password:\n- required\n- hashed",
        "<td>Password</td><td>optional</td>",
        "password:\n  - " + D + "{DB_PASSWORD}",
    ],
)
def test_prose_under_a_credential_label_is_kept(text):
    assert redact_text(text, raw=True)[0] == text


@pytest.mark.parametrize(
    "text",
    [
        "password:\n  - s3cr3tValue",
        "password: # prod\n  - s3cr3tValue  # rotate",
        "<td>Password</td><td>s3cr3tValue</td>",
        "<th>API token</th>\n<td class='v'>s3cr3tValue</td>",
        "<TD>Password</TD><TD><code>s3cr3tValue</code></TD>",
        "password:\n  - 's3cr3tValue and more'",
    ],
)
def test_one_token_value_under_a_credential_label_is_redacted(text):
    assert "s3cr3tValue" not in redact_text(text, raw=True)[0]
