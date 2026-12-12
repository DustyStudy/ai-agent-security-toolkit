"""Regressions for the round-23 middleware detection review: a Google API key ending in "-",
DLP surfaces without the raw-text passes, spaced values under credential keys, and an SSN
under a label key."""

from __future__ import annotations

import time

import pytest

from agentsec.middleware import AuditLogger, MemorySink
from agentsec.middleware.dlp import DEFAULT_DLP, DlpPolicy, ssn_labelled
from agentsec.middleware.redact import find_sensitive, redact_text
from agentsec.middleware.validators import OutputGuard, PIIValidator, SecretLeakValidator

# Built at runtime: a key literal in the source trips secret scanners.
_GOOGLE = "AI" + "za" + "Sy" + "Q3eGr7tUvWxYz0aBcDeFgHiJkLmNoPqU-"
_AWS = "AK" + "IA" + "Q3EGRSTUVWXYZ2AB"


def test_google_key_fixture_shape() -> None:
    assert len(_GOOGLE) == 39 and _GOOGLE.endswith("-")


@pytest.mark.parametrize(
    "text",
    [
        f"key: {_GOOGLE}",
        f'{{"key": "{_GOOGLE}"}}',
        _GOOGLE,
        f"use {_GOOGLE}. then",
        f"https://maps.example/api?key={_GOOGLE}&x=1",
        f"({_GOOGLE})",
        f"{_GOOGLE}-",
    ],
)
def test_google_key_ending_in_dash_is_found(text: str) -> None:
    for raw in (False, True):
        redacted, findings = redact_text(text, raw=raw)
        assert [f.kind for f in findings] == ["google_api_key"], (text, findings)
        assert _GOOGLE not in redacted and _GOOGLE[:-1] not in redacted
    assert DEFAULT_DLP.scan(text, "output").action == "redact"
    assert _GOOGLE[:-1] not in OutputGuard.default().process(text).text


def test_google_key_still_needs_its_end() -> None:
    # A longer run of key characters is not a key.
    assert not find_sensitive("AI" + "za" + "x" * 40)
    word_end = _GOOGLE[:-1] + "x"
    assert [f.kind for f in find_sensitive(f"k {word_end} k")] == ["google_api_key"]


def test_google_key_rule_is_linear() -> None:
    for text in ("AIza" + "-" * 200_000, ("AIza" + "a" * 34 + "-") * 5_000):
        start = time.perf_counter()
        find_sensitive(text, max_scan_chars=len(text), raw=True)
        assert time.perf_counter() - start < 2


@pytest.mark.parametrize(
    ("value", "tail", "kind"),
    [
        (_AWS, "\u200bok", "aws_access_key_id"),
        (_AWS, "\u00b9", "aws_access_key_id"),
        (_GOOGLE[:-1] + "x", "\u00b2", "google_api_key"),
        ("123-45-6789", "\u00b2", "us_ssn"),
        ("123-45-6789", "\u200b0", "us_ssn"),
    ],
)
def test_dlp_runs_the_raw_passes(value: str, tail: str, kind: str) -> None:
    text = f"note {value}{tail} end"
    out = DEFAULT_DLP.scan(text, "output")
    assert out.action == "redact", out
    assert value not in out.text and kind in {m.kind for m in out.matches}
    assert value not in OutputGuard.default().process(text).text
    if kind != "us_ssn":
        assert DEFAULT_DLP.scan_args({"body": text}, "t").action == "block"
    else:
        policy = DlpPolicy.from_dict({"categories": {"pii": {"tool_args": "block"}}})
        assert policy.scan_args({"body": text}, "t").action == "block"


def test_dlp_path_key_runs_the_raw_passes() -> None:
    result = DEFAULT_DLP.scan_args({f"{_AWS}\u200bok": "x"}, "t")
    assert result.action == "block"
    assert all(_AWS not in (m.location or "") for m in result.matches)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("password", "red fox ate pie"),
        ("password", "my SuperSecretPassword123"),
        ("password", "\tab cd"),
        ("password", 'a "b" c\nd'),
        ("client_secret", "ab cd ef gh"),
        ("api_key", "abc def"),
        ("auth", "x y z w v"),
        ("Authorization", "none"),
        ("Authorization", "correct horse battery staple"),
        ("Cookie", "a b c d"),
    ],
)
def test_any_four_characters_under_a_credential_key_block(key: str, value: str) -> None:
    assert DEFAULT_DLP.scan_args({key: value}, "t").action == "block"
    assert DEFAULT_DLP.scan_args({"headers": [[key, value]]}, "t").action == "block"


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("password", "abc"),
        ("password", "${DB_PASSWORD}"),
        ("NextToken", "ab cd ef"),
        ("token", 3600),
    ],
)
def test_credential_key_exceptions_stay(key: str, value: object) -> None:
    assert DEFAULT_DLP.scan_args({key: value}, "t").action is None


_PII_BLOCK = DlpPolicy.from_dict({"categories": {"pii": {"tool_args": "block"}}})


@pytest.mark.parametrize(
    "args",
    [
        {"ssn": "123456789"},
        {"ssn": 123456789},
        {"SSN": "123456789"},
        {"customer": {"social_security_number": "123456789"}},
        {"socialSecurityNumber": "123456789"},
        {"tin": "123456789"},
        {"taxpayer_id": "123456789"},
        {"customer_ssn": "123 45 6789"},
    ],
)
def test_ssn_under_a_label_key(args: dict[str, object]) -> None:
    assert _PII_BLOCK.scan_args(args, "t").action == "block"
    sink = MemorySink()
    AuditLogger(sink).log("tool_request", arguments=args)
    assert "6789" not in str(sink.records), sink.records


@pytest.mark.parametrize(
    "args",
    [{"order_id": "123456789"}, {"ssn": "000000000"}, {"tin_count": 123456789}],
)
def test_nine_digits_under_other_keys_pass(args: dict[str, object]) -> None:
    assert _PII_BLOCK.scan_args(args, "t").action is None
    sink = MemorySink()
    AuditLogger(sink).log("tool_request", arguments=args)
    assert str(next(iter(args.values()))) in str(sink.records)


# ---- review round 2


@pytest.mark.parametrize(
    "args",
    [
        {"ssn": ["123456789"]},
        {"ssn": {"v": "123456789"}},
        {"ssn": [{"v": 123456789}]},
        {"SSN Number": "123456789"},
        {"ssn-number": "123456789"},
        {"TIN No": "123456789"},
        {"ssn_number": "123456789"},
        {"ssnNumber": "123456789"},
        {"ssn_no": "123456789"},
        {"tax_id": "123456789"},
        {"taxIdNumber": 123456789},
    ],
)
def test_ssn_label_keys_and_nested_values(args: dict[str, object]) -> None:
    test_ssn_under_a_label_key(args)


@pytest.mark.parametrize("key", ["syntax_id", "account_no", "destination", "pin_number"])
def test_keys_that_only_look_like_ssn_labels_pass(key: str) -> None:
    test_nine_digits_under_other_keys_pass({key: "123456789"})


@pytest.mark.parametrize("value", ["$HOME my pass", "${X} red fox", "$abcd ef gh ij"])
def test_a_reference_shaped_first_word_does_not_shield_the_value(value: str) -> None:
    assert DEFAULT_DLP.scan_args({"password": value}, "t").action == "block"


@pytest.mark.parametrize("value", ["$HOME", "${DB_PW}", "%APPDATA%", "{{ secrets.X }}"])
def test_a_whole_reference_still_passes(value: str) -> None:
    assert DEFAULT_DLP.scan_args({"password": value}, "t").action is None


@pytest.mark.parametrize("tail", ["\u200bok", "\u2060", "\ufeff", "\u00ad1", "\uff41"])
def test_secret_leak_validator_runs_the_raw_passes(tail: str) -> None:
    text = f"k {_AWS}{tail}"
    v = SecretLeakValidator()
    assert v.check(text), text
    assert _AWS not in v.sanitize(text)


@pytest.mark.parametrize("tail", ["\u00b2", "\u200b0"])
def test_pii_validator_runs_the_raw_passes(tail: str) -> None:
    text = f"note 123-45-6789{tail} end"
    v = PIIValidator()
    assert v.check(text), text
    assert "123-45-6789" not in v.sanitize(text)


def test_ssn_labelled_is_linear() -> None:
    body = {"ssn": [str(i) for i in range(200_000)]}
    start = time.perf_counter()
    assert sum(1 for _ in ssn_labelled(body)) == 200_000
    deep: object = "123456789"
    for _ in range(50_000):  # no recursion limit: iterative
        deep = [deep]
    assert list(ssn_labelled({"ssn": deep}))[0][1] == "ssn: 123456789"
    assert time.perf_counter() - start < 5
