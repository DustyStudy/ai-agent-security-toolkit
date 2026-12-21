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


def test_google_key_is_bounded_by_its_length() -> None:
    # The key glued to the next word (LiteLLM joins Converse text blocks with no separator):
    # its prefix and fixed length bound it, so a longer run of key characters starts one.
    assert [f.kind for f in find_sensitive("AI" + "za" + "x" * 40)] == ["google_api_key"]
    word_end = _GOOGLE[:-1] + "x"
    assert [f.kind for f in find_sensitive(f"k {word_end} k")] == ["google_api_key"]


class _CountedSpots(list[int]):
    """Counts the spots a search touches, by iteration or by index."""

    touched = 0

    def __iter__(self):  # type: ignore[no-untyped-def]
        for x in super().__iter__():
            self.touched += 1
            yield x

    def __getitem__(self, i):  # type: ignore[no-untyped-def]
        self.touched += 1
        return super().__getitem__(i)


def test_search_at_resumes_without_stepping_over_earlier_spots() -> None:
    # The cause of the round-3 flake: islice(spots, k, None) walked the first k spots on every
    # resumed search, so a text with a match at each spot was quadratic. Counted, not timed.
    import re

    from agentsec.middleware.redact import _search_at

    spots = _CountedSpots(range(0, 100_000, 10))
    assert _search_at(re.compile("x"), spots, "a" * 100_000 + "x", 99_990) is None
    assert spots.touched <= 40, spots.touched  # the bisect (~14) and the last spot, not 10,000


def test_google_key_rule_is_linear() -> None:
    # Scaling, not a wall-clock bound: 8x the text in under 16x the time. The quadratic resume
    # (see above) took 25-30x on the second input; linear is 7-8x. Best of 3 on thread CPU.
    def took(text: str, times: int) -> float:
        start = time.thread_time()
        for _ in range(times):
            find_sensitive(text, max_scan_chars=len(text), raw=True)
        return time.thread_time() - start

    def per_scan(text: str) -> float:
        # Windows' thread clock ticks every 15.6 ms: repeat until the total reads >= 100 ms, so
        # one tick can't swing the ratio (a lone 1-tick small read once failed a linear run).
        times = 1
        while took(text, times) < 0.1 and times < 1 << 10:
            times *= 2
        return min(took(text, times) for _ in range(3)) / times

    for make in (lambda n: "AIza" + "-" * n, lambda n: ("AIza" + "a" * 34 + "-") * (n // 39)):
        small, large = per_scan(make(50_000)), per_scan(make(400_000))
        assert large < 16 * small, (small, large)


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
    # Only the data: a random session id or hash may contain "6789".
    assert "6789" not in str([r["data"] for r in sink.records]), sink.records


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


def _deep_time(depth: int) -> float:
    deep: object = "123456789"
    for _ in range(depth):  # no recursion limit: iterative
        deep = [deep]
    best = float("inf")
    for _ in range(3):
        start = time.perf_counter()
        found = list(ssn_labelled({"ssn": deep}))
        best = min(best, time.perf_counter() - start)
    assert found[0][1] == "ssn: 123456789" and len(found[0][0]) == depth + 1
    return best


def test_ssn_labelled_is_linear() -> None:
    body = {"ssn": [str(i) for i in range(200_000)]}
    assert sum(1 for _ in ssn_labelled(body)) == 200_000
    # A path copied per level is quadratic in depth: 4x the depth took ~16x the time.
    small, large = _deep_time(5_000), _deep_time(20_000)
    assert large < 8 * max(small, 1e-3), (small, large)


# ---------------------------------------------------------------------- review round 23 (Codex)
_PASSPHRASE = "red fox " + "ate pie"  # built at runtime: a literal trips secret scanners


def test_a_credential_key_under_an_ssn_label_keeps_its_name() -> None:
    result = DEFAULT_DLP.scan_args({"ssn": {"pass" + "word": _PASSPHRASE}}, "t")
    assert result.action == "block"
    assert "password_assignment" in {m.kind for m in result.matches}


@pytest.mark.parametrize("pair", [["tax_id", "345678901"], ("SSN", 345678901)])
def test_an_ssn_label_in_a_name_value_pair_is_scanned_and_redacted(pair) -> None:
    args = {"fields": [list(pair)]}
    assert "us_ssn" in {m.kind for m in DEFAULT_DLP.scan_args(args, "t").matches}
    sink = MemorySink()
    AuditLogger(sink).log("x", args=args)
    assert "345678901" not in str(sink.records)


def test_ssn_labelled_reads_json_string_arguments() -> None:
    body = {"arguments": '{"taxpayer_id": "345678901"}'}
    assert [t for _, t in ssn_labelled(body)] == ["ssn: 345678901"]


def test_a_labelled_ssn_the_value_shows_alone_is_left_to_redact() -> None:
    from agentsec.gateway.outbound import labelled

    policy = DlpPolicy.from_dict({"categories": {"pii": {"upstream": "redact"}}})
    assert labelled({"ssn": "345-67-8901"}, policy) == []
    assert [m.action for m in labelled({"ssn": "345678901"}, policy)] == ["block"]
