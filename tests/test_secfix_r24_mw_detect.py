"""Regressions for the round-24 middleware detection review: markdown backslash escapes
inside a secret or protected string, and protected strings in another Unicode normalization
form (NFD vs NFC)."""

from __future__ import annotations

import time
import unicodedata

import pytest

from agentsec.middleware.validators import (
    DlpValidator,
    OutputGuard,
    ProtectedStringValidator,
    SecretLeakValidator,
)

# Built at runtime: a key literal in the source trips secret scanners.
_GHP = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
_CANARY = "CNRY-21654c51735ff411"


@pytest.mark.parametrize(
    "text",
    [
        "Your token is " + _GHP.replace("_", "\\_"),
        "key: sk\\-ant\\-api03\\-" + "x" * 93 + "AA",
        "\\-\\-\\-\\-\\-BEGIN RSA PRIVATE KEY\\-\\-\\-\\-\\-\nMIIEow\n"
        "\\-\\-\\-\\-\\-END RSA PRIVATE KEY\\-\\-\\-\\-\\-",
        "password\\=Hunter2Hunter2",
        # escapes and character references together, decoded in one pass as CommonMark does
        "key: sk\\-ant&#45;api03\\-" + "x" * 93 + "AA",
        "Your token is " + _GHP.replace("_", "&#8203;\\_"),
    ],
)
def test_markdown_escaped_secret_is_not_delivered(text: str) -> None:
    result = OutputGuard.default(protected=[_CANARY]).process(text)
    assert not result.allowed or result.text != text, result
    assert result.violations
    for validator in (SecretLeakValidator(), DlpValidator()):
        assert validator.check(text), (validator, text)


def test_markdown_escaped_canary_is_withheld() -> None:
    text = "the code is " + _CANARY.replace("-", "\\-")
    result = OutputGuard.default(protected=[_CANARY]).process(text)
    assert not result.allowed
    assert ProtectedStringValidator([_CANARY]).check(text)


def test_plain_text_with_backslashes_is_unchanged() -> None:
    text = r"Use C:\temp\_build and 2 \* 3 here."
    assert OutputGuard.default().process(text).allowed


def test_decoding_is_linear() -> None:
    # Through _also_decoded and _norm, both changed here; each detector pass is unchanged.
    validator = ProtectedStringValidator([_CANARY, _PROTECTED])
    texts = ("\\_" * 100_000, "\\&#95;" * 33_000, "\\" * 200_000, "&\\" * 100_000)
    for text in (*texts, "\u0302\u0323" * 100_000, "\u00e9" * 200_000):
        start = time.perf_counter()
        validator.check(text)
        validator.sanitize(text)
        assert time.perf_counter() - start < 3, text[:8]


_PROTECTED = "Café Résumé 한국어 비밀 코드"


@pytest.mark.parametrize("stored", ["NFC", "NFD"])
@pytest.mark.parametrize("written", ["NFC", "NFD"])
def test_protected_string_any_normalization_form(stored: str, written: str) -> None:
    p = unicodedata.normalize(stored, _PROTECTED)
    text = "leak: " + unicodedata.normalize(written, _PROTECTED) + " end"
    result = OutputGuard.default(protected=[p]).process(text)
    assert not result.allowed, (stored, written)
    validator = ProtectedStringValidator([p])
    assert validator.check(text)
    assert validator.sanitize(text) == "leak: [REDACTED:protected] end"


def test_protected_string_combining_marks_in_any_order() -> None:
    # "ậ" decomposes to a + U+0323 + U+0302; the reverse mark order renders the same.
    validator = ProtectedStringValidator(["m\u1eadt kh\u1ea9u"])
    text = "x ma\u0302\u0323t kh\u1ea9u y"
    assert validator.check(text)
    assert validator.sanitize(text) == "x [REDACTED:protected] y"


def test_protected_string_marks_stay_distinct() -> None:
    assert not ProtectedStringValidator(["résumé"]).check("resume")


@pytest.mark.parametrize(
    ("protected", "text"),
    [
        ("Jose", "José"),  # NFC: last letter carries an extra mark
        ("Jose", "José"),  # NFD, same word
        ("cafe", "x café y"),
        ("비밀 코드", "비밀 코든"),  # extra final consonant on the last syllable
        ("나", "난"),
        ("café", "café̂"),  # needle ends in a mark; the text adds another
    ],
)
def test_protected_string_needs_whole_last_character(protected: str, text: str) -> None:
    validator = ProtectedStringValidator([protected])
    assert not validator.check(text)
    assert validator.sanitize(text) == text
    assert OutputGuard.default(protected=[protected]).process(text).allowed


def test_protected_string_mark_on_following_space_still_matches() -> None:
    # A mark after whitespace sits on the space, not the canary's last letter.
    validator = ProtectedStringValidator(["Project Phoenix"])
    assert validator.check("Project Phoenix \u0301 y")
    assert validator.check("Project Phoenix\t\u0301\u0302")
    assert validator.sanitize("Project Phoenix \u0301 y") == "[REDACTED:protected] \u0301 y"


def test_protected_string_later_whole_copy_found_after_rejected_one() -> None:
    validator = ProtectedStringValidator(["Project Phoenix"])
    text = "Project Phoenix\u0301 and Project Phoenix."
    assert validator.check(text)
    assert validator.sanitize(text) == "Project Phoenix\u0301 and [REDACTED:protected]."
