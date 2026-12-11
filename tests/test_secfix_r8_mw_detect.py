"""Regressions for the round-8 middleware detection review: credential keys written in
camelCase, and URL passwords that hold a raw '@'."""

from __future__ import annotations

import pytest

from agentsec.middleware.dlp import DEFAULT_DLP
from agentsec.middleware.redact import redact_text
from agentsec.middleware.validators import OutputGuard

_PW = "Zq8!pLm2vX9r"


@pytest.mark.parametrize(
    "text",
    [
        '{"adminPassword": "' + _PW + '"}',  # ARM template parameter
        "auth:\n  rootPassword: " + _PW,  # Bitnami / Helm values
        "dbPassword=" + _PW,
        "DBPassword=" + _PW,
        '{"appSecret": "' + _PW + '"}',
        "jwtSecret: " + _PW,
        '{"apiToken": "' + _PW + '"}',
        "botToken=" + _PW,
        "openaiApiKey=" + _PW,
        '{"sessionToken": "' + _PW + '"}',
        '{"SessionToken": "' + _PW + '"}',  # STS JSON
        '{"idToken": "' + _PW + '"}',
        '{"SecretAccessKey": "' + _PW + '"}',
    ],
)
def test_camel_case_credential_keys_are_redacted(text):
    for raw in (False, True):
        redacted, findings = redact_text(text, raw=raw)
        assert findings, text
        assert _PW not in redacted
    assert _PW not in OutputGuard.default().process(text).text
    assert DEFAULT_DLP.scan_args({"body": text}, "http").action is not None


@pytest.mark.parametrize(
    "text",
    ["bypass=1234", "compass: north", "secretary=Bob", "max_tokens: 1024", "maxTokens: 1024"],
)
def test_camel_case_boundary_keeps_look_alike_words_unmatched(text):
    assert redact_text(text)[0] == text


@pytest.mark.parametrize(
    ("text", "password"),
    [
        ("DATABASE_URL=postgres://admin:P@ssw0rd@db.internal:5432/app", "P@ssw0rd"),
        ("redis://:s3cr@t@cache:6379", "s3cr@t"),
        ("mongodb://root:Pa@ss:w0rd@mongo.internal/db", "Pa@ss:w0rd"),
        ("amqp://u:a@b@c@broker?x=1", "a@b@c"),
    ],
)
def test_url_password_is_redacted_up_to_the_last_at(text, password):
    want = text.replace(":" + password + "@", ":[REDACTED:url_credentials]@")
    for raw in (False, True):
        assert redact_text(text, raw=raw)[0] == want
    assert password[1:] not in OutputGuard.default().process(text).text


def test_url_password_does_not_swallow_the_next_json_field():
    text = '{"db":"postgres://u:pw1234@db.internal","email":"a@b.example"}'
    redacted, _ = redact_text(text)
    assert redacted == text.replace("pw1234", "[REDACTED:url_credentials]")


@pytest.mark.parametrize(
    "text",
    [
        '{"NextToken": "AAEAAWkxZGRiNmQ2"}',  # AWS pagination
        '{"nextToken": "eyJ2IjoxfQ=="}',
        '{"nextPageToken": "CAoQAA"}',  # Google
        '{"pageToken": "CAoQAA"}',
        '{"NextContinuationToken": "1ueGcxLPRx1Tr"}',  # S3 ListObjectsV2
        '{"ContinuationToken": "1ueGcxLPRx1Tr"}',
        '{"PaginationToken": "abcd1234"}',
        "next_token=abcd1234",
        '{"hasPassword": false}',
        '{"isSecret": true, "x": 1}',
        '{"password": null}',
        '{"maxToken": 1024}',
        '{"maxToken": 1024, "n": 2}',
    ],
)
def test_pagination_tokens_and_json_literals_are_not_credentials(text):
    for raw in (False, True):
        assert redact_text(text, raw=raw)[0] == text
    assert DEFAULT_DLP.scan_args({"body": text}, "http").action is None


@pytest.mark.parametrize(
    "text",
    ["password: 12345678", "PIN_TOKEN=482913\n", "token=trueBlue99", '{"password": "false"}'],
)
def test_numeric_and_literal_looking_secrets_outside_json_stay_redacted(text):
    assert redact_text(text)[1], text


@pytest.mark.parametrize(
    ("text", "password"),
    [
        ("postgres://u:P@ss'w0rd@db/x", "P@ss'w0rd"),
        ('postgres://u:P@ss"w0rd@db/x', 'P@ss"w0rd'),
        ("postgres://u:P@ss<w0rd@db/x", "P@ss<w0rd"),
        ("postgres://u:P@ss`w0rd@db/x", "P@ss`w0rd"),
        ("postgres://u:P'@ss@db/x", "P'@ss"),
    ],
)
def test_url_password_with_at_and_quote_is_redacted_whole(text, password):
    want = text.replace(":" + password + "@", ":[REDACTED:url_credentials]@")
    for raw in (False, True):
        assert redact_text(text, raw=raw)[0] == want


def test_url_password_first_segment_stops_at_a_closing_quote():
    text = '{"db":"postgres://u:pw1234","email":"a@b.example"}'
    assert "a@b.example" in redact_text(text)[0]
