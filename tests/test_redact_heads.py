"""Rules are tried only where their heads match, found once per line (redact/heads.py and
scan._Lines): the findings are those of the unfiltered scan, for one text and for many readings."""

from __future__ import annotations

import random
import re

import pytest

from agentsec.middleware import redact
from agentsec.middleware.redact import find_sensitive, scan
from agentsec.middleware.redact.heads import head_of
from agentsec.middleware.validators import OutputGuard
from tests.conftest import fake_github_token
from tests.test_lane_a_redact_prefilter import _CORPUS, _key, _mutations, _unfiltered
from tests.timing import cpu_budget


@pytest.fixture(autouse=True)
def _always_by_line(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scan, "_PREFILTER_MIN", 0)
    monkeypatch.setattr(scan, "_LINES_MIN", 0)
    monkeypatch.setattr(scan, "_LINES_ALONE", 0)


@pytest.mark.parametrize(
    ("source", "head"),
    [
        (r"key=\s*(\w+)", r"key="),  # \s may read the next line
        (r"key=(?!\s)\w{4}", r"key=(?!\s)(?:\w){4,4}"),  # a lookahead may read the line feed
        (r"key=(?!\s*x)\w{4}", r"key="),  # but not past it
        (r"key=[a-z]{8,}", r"key=(?:[a-z]){8}"),  # a long repeat ends it
        (
            r"key(?:=[ \t]*\w|\n\w)z",
            r"key(?:=(?:[ \t]){0,}\w|)",
        ),  # one branch goes on: z is not read
        (r"(['\"])key\1:", r"(?P<g1>['\"])key(?P=g1):"),
        (r"\Akey", ""),  # the text's start is no line's
        (r"[{,]\s*key", ""),  # a comma is everywhere
    ],
)
def test_a_head_reads_one_line(source: str, head: str) -> None:
    got = head_of(source, 0)
    assert bool(got) == bool(head)
    for text in ("key=ab1cdefgh\n", "key= abcd", "'key': 'key\"", "key=\n", "key\nz", "xkey=abcz"):
        assert [m.start() for m in re.finditer(got, text)] == [
            m.start() for m in re.finditer(head, text)
        ]


def test_an_ascii_line_reads_the_same_under_unicode_and_ascii_rules() -> None:
    # scan._Lines shares ASCII lines between them. Only these characters match an ASCII letter
    # under IGNORECASE and Unicode rules alone, so no rule may be written with one.
    for rule in (*redact._RULES, redact._EMAIL):
        assert not set(map(chr, redact._LOWER)) & set(rule.pattern.pattern)


@pytest.mark.parametrize("shard", range(4))
def test_every_match_starts_where_its_head_does(shard: int) -> None:
    rng = random.Random(shard)
    place = scan._heads()[1]
    assert len(place) > 1.7 * len(redact._RULES)  # most have one, in both kinds of rules
    for s in _CORPUS[shard::16]:
        for text in (s, *_mutations(s, rng)):
            for rules in (redact._RULES, redact._RAW_RULES):
                spots = scan._Lines().spots(text, list(rules), rules is redact._RAW_RULES)
                for rule in rules:
                    if (head := place.get(id(rule.pattern))) is None:
                        continue
                    starts, pos = set(spots.get(head, ())), 0
                    while (m := rule.pattern.search(text, pos)) is not None:
                        assert m.start() in starts, (rule.kind, text)
                        pos = m.start() + 1


@pytest.mark.parametrize("seed", range(6))
def test_readings_that_share_lines_find_what_each_would_alone(seed: int) -> None:
    rng = random.Random(seed)
    lines = [s for s in _CORPUS if len(s) < 300]
    text = rng.choice(["\n", "\r\n", "\n\n"]).join(rng.choice(lines) for _ in range(40))
    with scan.shared_lines():
        for _ in range(8):
            for kw in ({"raw": True}, {"include_email": True, "escapes": True}):
                assert _key(find_sensitive(text, **kw)) == _key(_unfiltered(text, **kw)), text
            parts = text.split("\n")
            at = rng.randrange(len(parts))
            parts[at] = rng.choice([rng.choice(lines), "", parts[at] + "\u00e9", parts[at][1:]])
            text = "\n".join(parts[: rng.randrange(len(parts) // 2, len(parts)) + 1])


def test_no_line_outlives_the_call() -> None:
    guard = OutputGuard.default(allowed_hosts=["ok.com"])
    assert guard.process("intro\n**token** " + fake_github_token() + "\n").violations
    assert getattr(scan._SHARED, "lines", None) is None
    with pytest.raises(ZeroDivisionError), scan.shared_lines():
        raise ZeroDivisionError
    assert scan._SHARED.lines is None


def test_starts_inside_a_long_token_stay_linear() -> None:
    for unit in ("sk-" + "ant-", "xox" + "b-", "password=", "glp" + "at-"):
        with cpu_budget(2.0, f"100k of {unit}"):
            find_sensitive(unit * (100_000 // len(unit)), raw=True)
