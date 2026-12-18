"""Dec 18 Lane A pass 3: Cyrillic and Greek look-alike letters inside a secret."""

from __future__ import annotations

import time

import pytest

from agentsec.middleware.dlp import DlpPolicy
from agentsec.middleware.redact import find_sensitive, redact_text

AK = "AK" + "IA" + "QZ7RT2XW4VB6NM8P"
GH = "gh" + "p_" + "aB3xQ9" * 6


def _swap(text: str, table: dict[str, str]) -> str:
    return "".join(table.get(c, c) for c in text)


CYR = {"A": "\u0410", "K": "\u041a", "I": "\u0406", "Q": "\u051a", "p": "\u0440", "h": "\u04bb"}
GREEK = {"A": "\u0391", "K": "\u039a", "I": "\u0399", "B": "\u0392", "M": "\u039c"}


@pytest.mark.parametrize("secret", [AK, GH])
@pytest.mark.parametrize("table", [CYR, GREEK])
def test_lookalike_letters_do_not_hide_a_token(secret: str, table: dict[str, str]) -> None:
    hidden = _swap(secret, table)
    assert hidden != secret or table is GREEK
    text = "key " + hidden + " end"
    out = redact_text(text)[0]
    assert hidden not in out
    assert out.startswith("key ") and out.endswith(" end")
    assert DlpPolicy().scan_args("tool", {"x": text}) is not None


@pytest.mark.parametrize(
    "text",
    [
        "Привет, как дела? Это обычный текст на русском языке.",
        "Καλημέρα, αυτό είναι ένα κείμενο στα ελληνικά.",
        "КАКАЯ ХОРОШАЯ ПОГОДА СЕГОДНЯ В МОСКВЕ",
    ],
)
def test_ordinary_cyrillic_and_greek_not_flagged(text: str) -> None:
    assert not [f for f in find_sensitive(text) if f.category == "secret"]


def test_lookalike_fold_linear() -> None:
    start = time.process_time()
    find_sensitive("\u0410\u041a\u0406" * 70_000)
    assert time.process_time() - start < 5


# Codex review: a math form NFKC folds to a look-alike (U+1D6A8 to Greek Alpha), Greek rho.
@pytest.mark.parametrize("table", [{"A": "\U0001d6a8"}, {"p": "\u03c1"}])
def test_lookalike_after_nfkc_and_greek_rho(table: dict[str, str]) -> None:
    for secret in (AK, GH):
        hidden = _swap(secret, table)
        assert hidden not in redact_text("key " + hidden + " end")[0]


# Opus re-attack: Latin, Armenian, Cherokee, Lisu forms, and a combining mark on a letter.
@pytest.mark.parametrize(
    "table",
    [
        {"g": "\u0261"},
        {"g": "\u050d"},
        {"a": "\u0251"},
        {"A": "\u13aa"},
        {"A": "\ua4ee"},
        {"I": "\u04c0"},
        {"A": "A\u0300"},
        {"I": "I\u0323"},
    ],
)
def test_more_lookalikes_and_combining_marks(table: dict[str, str]) -> None:
    for secret in (AK, GH):
        hidden = _swap(secret, table)
        out = redact_text("key " + hidden + " end")[0]
        assert hidden not in out and out.startswith("key ") and out.endswith(" end")


def test_cyrillic_ka_in_a_token_body() -> None:
    hidden = "gh" + "p_" + ("\u043a3xQ9zB") * 6
    out = redact_text("key " + hidden + " end")[0]
    assert hidden not in out and out.startswith("key ") and out.endswith(" end")
