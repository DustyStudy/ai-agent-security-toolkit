"""The AWS secret access key detector's end lookahead: same spans as before, linear time."""

from __future__ import annotations

import re

from agentsec.middleware.redact import _RULES, redact_text
from tests.timing import cpu_budget

# This 200k-char scan: ~1.1 s CPU alone, up to ~4.2 s under pytest -n auto (24 workers); 4.5 s
# (x BUDGET_SCALE) keeps a 2x margin and the old quadratic lookahead still takes minutes.
_LINEAR = 4.5

_RULE = next(r for r in _RULES if r.kind == "aws_secret_access_key")
# The lookahead before the fix: same matches, quadratic on a long run of key characters.
_OLD = re.compile(
    _RULE.pattern.pattern.replace("(?![A-Za-z0-9]*[/+=])", "(?![A-Za-z0-9/+=]*[/+=])")
)
KEY = "aB3d" * 4 + "Q/" + "zY9x" * 5 + "r+"  # 40 key characters, built at runtime


def _spans(rx: re.Pattern[str], text: str) -> list[tuple[int, int]]:
    return [m.span(_RULE.group) for m in rx.finditer(text)]


def test_detector_spans_are_unchanged() -> None:
    assert _RULE.pattern.pattern != _OLD.pattern  # the fixed lookahead is in place
    cases = [
        f"aws_secret_access_key = {KEY}",
        f"aws_secret_access_key={KEY}word",  # a word glued on: still a key
        f"AWS secret: {KEY}/more/path",  # a longer run with "/": a path, not a key
        f"secret_access_key: {KEY}+x",
        f"aws sk '{KEY}' and aws sk \"{KEY[:39]}\"",
        f"SecretAccessKey: {KEY}abc==",
        f"aws_secret_access_key={'A' * 40}",
        f"aws_secret_access_key={'A' * 60}",
        f"aws_secret_access_key={'A' * 39}/",
        "aws_secret_access_key=" + "/" * 40,
        "awssk=" * 40,
        "awssk=" * 40 + "aws sk=" + "B" * 40,
    ]
    for text in cases:
        assert _spans(_RULE.pattern, text) == _spans(_OLD, text), text
    assert _spans(_RULE.pattern, cases[0]) and not _spans(_RULE.pattern, cases[2])


def test_detector_is_linear_on_a_long_run() -> None:
    # One run of key characters full of key prefixes, just under the scan limit: the old
    # lookahead rescanned the rest of the run after each one (minutes; under a second now).
    text = "awssk=" * 33_333
    with cpu_budget(_LINEAR):
        assert redact_text(text) == (text, [])


def test_lookup_fallback_keyword_literal_is_a_value() -> None:
    # A get*/env call's first literal is a lookup key only when positional or a key's keyword:
    # a default=/fallback= literal is the value, as in os.environ.get("K", default="lit").
    lit = "Zq8v" + "Lm2pXr7t"  # synthetic
    for call in ("get_secret(default=", "get_secret(fallback=", 'os.environ.get("K", default='):
        text = f'password = {call}"{lit}")'
        assert lit not in redact_text(text)[0], text
    for call in ('get_secret("DB_PASSWORD")', 'get_secret(name="DB_PASSWORD")'):
        text = f"password = {call}"
        assert redact_text(text) == (text, []), text
