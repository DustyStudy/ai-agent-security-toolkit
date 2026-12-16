"""Holdback, lane B pass 2 (S-5, S-6): a %-encoded character reference is no window context,
and code generics or balanced brackets in a tag no longer send the answer to buffering."""

from __future__ import annotations

import time

import pytest

from agentsec.gateway.holdback import Holdback, _markup
from agentsec.gateway.policyset import group_policy
from agentsec.middleware.validators import OutputGuard
from agentsec.sandbox.policy import Policy
from tests.test_laneb_p2_holdback import prose
from tests.timing import cpu_budget

CANARY = "CANARY-" + "q7Zp" * 8  # 39 chars, fake
PROSE = "This paragraph explains the idea in plain words so the reader can follow along. " * 6
F = "```"


def policy(protected: list[str]):  # type: ignore[no-untyped-def]
    return group_policy(
        "g", Policy(), stream_mode="holdback", holdback_chars=256, protected=protected
    )


def stream(text: str, size: int = 1) -> tuple[str, Holdback]:
    gp = policy([CANARY])
    held = Holdback(gp.output_guard, gp.holdback_chars)
    return "".join(held.feed(text[i : i + size]) for i in range(0, len(text), size)), held


def split(gap: str) -> str:
    body = gap.join(CANARY[i : i + 6] for i in range(0, len(CANARY), 6))
    return "The value is: " + body + "\n\nDone. " + "More prose here. " * 60


@pytest.mark.parametrize(
    "gap",
    [
        "%26ZeroWidthSpace%3B" * 60,
        "%26NonBreakingSpace%3B" * 60,
        "%26nbsp%3B" * 200,
        "%26#8203;" * 150,
        "%26shy%3B" * 200,
        # the same, encoded other ways a URL reading decodes
        "%2526nbsp%253B" * 150,
        "%u0026nbsp%3B" * 150,
        "%26n%62sp%3B" * 150,
        "%26%23" + "0" * 400 + "8203;",
        "%26nbsp%3B " * 150,
    ],
    ids=lambda gap: gap[:24],
)
def test_percent_encoded_reference_padding_releases_nothing(gap):
    # S-5: the URL reading decodes "%26nbsp%3B" to "&nbsp;" and then to a space, so the
    # protected string reads whole; the reference's name must not count as window context.
    assert policy([CANARY]).output_guard.process(split(gap)).allowed is False
    out, _ = stream(split(gap))
    assert out == ""


def test_reference_brackets_pair_as_decoded():
    # "&#91;" decodes to "[" before a reading pairs brackets: its link text is masked, so a
    # long image alt made of references pads nothing.
    mask = _markup("&#33;&#91;alt text&#93;(p.png) after")
    assert mask is not None
    text = "&#33;&#91;alt text&#93;(p.png) after"
    assert all(mask[i] for i in range(text.index("alt"), text.index(" after")))
    assert not any(mask[text.index("after") :])
    gap = "&#33;&#91;" + "x" * 600 + "&#93;(p.png)"
    out, _ = stream(split(gap), 4)
    assert CANARY[:6] not in out


@pytest.mark.parametrize(
    "tag",
    [
        '<a title="[">',  # pairs with a "]" after the tag once a reading drops it
        '<a title="]">',
        '<a title="[x](">',  # a destination that may run past the tag
        '<a b="<i [>" c="]">',  # a reading may cut the tag at the inner "<"
        '<a title="\\[]">',
    ],
)
def test_brackets_that_may_pair_outside_a_tag_still_buffer(tag):
    assert _markup(f"[x {tag} y] z") is None


@pytest.mark.parametrize(
    "name, answer",
    [
        (
            "ts generics",
            f"{F}ts\nasync function load(): Promise<string[]> {{\n  return [];\n}}\n{F}",
        ),
        ("java", f"{F}java\nList<String[]> rows = new ArrayList<>();\n{F}"),
        ("rust", f"{F}rust\nfn f(x: &[u8]) -> Vec<[u8; 32]> {{ x.to_vec() }}\n{F}"),
        ("html form array", f'{F}html\n<input name="items[]" value="a">\n{F}'),
        ("entity bracket", "Write &#91;1&#93; for a literal bracket."),
        ("comparison", "Use a[i] < b[j] when a[k] > 0."),
    ],
)
def test_code_answers_stream(name, answer):
    # S-6: these used to fall back to buffering after the first ~160 characters.
    text = f"{PROSE}\n{answer}\n{PROSE}{PROSE}"
    gp = policy(["ZEBRA-CANARY-77"])
    held = Holdback(gp.output_guard, gp.holdback_chars)
    out = "".join(held.feed(text[i : i + 4]) for i in range(0, len(text), 4))
    assert not held.buffering, name
    assert text.startswith(out) and len(out) > len(PROSE) + len(answer)


def test_percent_reference_masking_stays_linear():
    # Each %-run is decoded once and each reference masked once, even in one long token.
    guard = OutputGuard.default()
    for text in (
        " ".join(f"{w}%26amp%3B" for w in prose(12_000).split()),
        "%26a" * 6_000 + " " + prose(12_000),
    ):
        start = time.thread_time()
        guard.process(text)
        base = time.thread_time() - start
        held = Holdback(guard, 256)
        with cpu_budget(max(25 * base, 0.5), f"vs buffer mode {base:.3f}s"):
            released = "".join(held.feed(text[i : i + 4]) for i in range(0, len(text), 4))
        assert text.startswith(released)
