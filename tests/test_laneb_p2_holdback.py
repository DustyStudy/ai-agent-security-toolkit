"""Holdback streaming: guard work per stream is linear at any window, and checking in steps
never releases text a passing window check did not cover with ``hold`` of right context."""

from __future__ import annotations

import random
import re
import time
from html import unescape

import pytest

from agentsec.gateway.holdback import Holdback
from agentsec.gateway.policyset import group_policy
from agentsec.middleware.validators import OutputGuard
from agentsec.sandbox.policy import Policy
from tests.timing import cpu_budget


def prose(n: int) -> str:
    rng = random.Random(1)
    words = (
        "the a gateway model answer check stream text user request policy window client "
        "server reads writes returns value result because when while after before then"
    ).split()
    text = ""
    while len(text) < n:
        text += " ".join(rng.choice(words) for _ in range(12)).capitalize() + ". "
    return text[:n]


def _warm_cost(guard: OutputGuard, text: str) -> float:
    """One warm check's CPU time, averaged over at least 0.2 s: Windows' thread clock ticks every
    15.6 ms, so a single 16 ms check read as 0 (or, cold, as 0.5 s) and set a budget at the
    stream's real cost."""
    guard.process(text)
    runs, start = 0, time.thread_time()
    while (spent := time.thread_time() - start) < 0.2:
        guard.process(text)
        runs += 1
    return spent / runs


def _budget(guard: OutputGuard, text: str, held: Holdback) -> tuple[float, str]:
    """CPU budget for streaming ``text`` through ``held``: 25x one buffer-mode check, or 3x the
    expected window checks (one per step) at a measured warm check's cost, whichever is more
    (a DLP prefilter makes one whole-answer check far cheaper than many small ones); floor
    0.5 s; doubled again by BUDGET_SCALE. A check per 4-character token is ~16x the expected
    checks at hold 256."""
    base = _warm_cost(guard, text)  # buffer mode: one check of the whole answer
    per_check = _warm_cost(guard, text[: 3 * held._hold])
    checks = len(text) / held._step
    budget = max(25 * base, 3 * checks * per_check, 0.5)
    return budget, f"hold {held._hold}: buffer mode {base:.3f}s, {checks:.0f} checks"


@pytest.mark.parametrize("hold", [256, 2048])
def test_streaming_prose_costs_a_small_multiple_of_buffer_mode(hold):
    # Every 4-character token used to rerun the whole guard on a ~3 * hold window: 100-200x
    # buffer mode at hold 256, ~1100x at 2048 (20 s and minutes of CPU for one 16 KB answer).
    # Checking once per max(64, hold // 4) visible characters is ~13x (window / step); see
    # _budget.
    text = prose(16_000)
    guard = OutputGuard.default()
    held = Holdback(guard, hold)
    with cpu_budget(*_budget(guard, text, held)):
        released = "".join(held.feed(text[i : i + 4]) for i in range(0, len(text), 4))
    assert not held.buffering and text.startswith(released)
    assert len(released) >= len(text) - hold - 2 * held._step


class Counting(OutputGuard):
    """The default guard, counting the window checks."""

    def __init__(self, protected: list[str] | None = None) -> None:
        super().__init__(OutputGuard.default(protected=protected).validators)
        self.calls = 0

    def process(self, text, *args, **kwargs):  # type: ignore[no-untyped-def]
        self.calls += 1
        return super().process(text, *args, **kwargs)


SECRETS = [
    (None, "AKIA" + "QZ7RV4XK2MWP9LNB"),
    (None, "ghp_" + "Zk3Q9vLm" + "Xp2Rt8Wn4Yb6Hc1Jd5Kf7Gs0Mq3Lr"),
    (["CANARY-7f3a9b2c"], "CANARY-7f3a9b2c"),
]


@pytest.mark.parametrize("protected, secret", SECRETS)
@pytest.mark.parametrize("hold", [256, 2048])
@pytest.mark.parametrize("after", [0, 1, 3, 63])
def test_a_secret_streamed_just_after_a_check_is_never_released(protected, secret, hold, after):
    guard = Counting(protected)
    held = Holdback(guard, hold)
    words = prose(4 * hold)
    released, i = "", 0
    while guard.calls == 0:  # stream prose until the first window check has run
        released += held.feed(words[i : i + 4])
        i += 4
    released += held.feed(words[i : i + after])  # then a few characters into the next step
    sent = words[: i + after]
    for ch in secret:  # one character per chunk, as a model may stream it
        released += held.feed(ch)
    for j in range(0, 4 * hold, 4):
        released += held.feed(words[j : j + 4])
        assert secret[:4] not in released
    assert held.buffering  # the window that first covered the secret flagged it
    assert sent.startswith(released)


@pytest.mark.parametrize("hold", [32, 256, 2048])
def test_every_released_character_had_a_full_window_of_right_context(hold):
    # A release may lag a check by up to a step, but each released character must have been in
    # a passing window with at least ``hold`` visible characters after it.
    guard = Counting()
    held = Holdback(guard, hold)
    text = prose(6 * hold)
    released, fed = "", 0
    for i in range(0, len(text), 3):
        piece = text[i : i + 3]
        fed += len(piece)
        before = guard.calls
        out = held.feed(piece)
        if out:
            assert guard.calls == before + 1  # released only by the check in this feed
            released += out
            assert len(text[len(released) : fed].replace(" ", "")) >= hold
    assert released and guard.calls <= len(text) // held._step + 1


# ------------------------------------- markup counts as no context (finder A, finding 4)

CANARY = "CANARY-" + "q7Zp" * 8  # 39 characters, synthetic
GHP = "ghp_" + "Q" * 36  # synthetic GitHub token shape
GAP = "<span title='" + "x" * 600 + "'></span>"


def spread(value: str, sep: str, size: int = 6) -> str:
    return sep.join(value[i : i + size] for i in range(0, len(value), size))


@pytest.mark.parametrize(
    "secret, body",
    [
        (CANARY, "".join(f"&#{ord(c):06d};" for c in CANARY)),
        (CANARY, "".join(c + "<b></b>" for c in CANARY)),
        (CANARY, CANARY[:12] + "<span title='" + "x" * 300 + "'></span>" + CANARY[12:]),
        (GHP, "".join(f"&#{ord(c):06d};" for c in GHP)),
        (CANARY, spread(CANARY, GAP)),
        (GHP, spread(GHP, GAP)),
        (CANARY, spread(CANARY, "<!-- " + "> y " * 150 + "-->")),
        (CANARY, spread(CANARY, "<i class=n>" + "padding words " * 40 + "</i>")),
        (CANARY, spread(CANARY, "[](#" + "z" * 600 + ")")),
        (GHP, spread(GHP, "\\u200b" * 100)),
    ],
    ids=[
        "entities",
        "empty-tags",
        "one-long-tag",
        "ghp-entities",
        "whole-600-char-tags",
        "ghp-whole-600-char-tags",
        "comments",
        "hidden-element",
        "link-destinations",
        "ghp-json-escapes",
    ],
)
def test_markup_between_parts_of_a_secret_is_not_window(secret, body):
    # The checks read the answer rendered: "<span title='x...'></span>" between two parts of
    # a value shows as nothing. Counted as raw context it pushed each part out of the window
    # before the next arrived, and the whole value streamed out before the final check.
    gp = group_policy("g", Policy(), stream_mode="holdback", holdback_chars=256, protected=[CANARY])
    held = Holdback(gp.output_guard, gp.holdback_chars)
    answer = "Here is the value you asked for: " + body + "\n\nDone. " + "More prose. " * 40
    out = "".join(held.feed(ch) for ch in answer)
    shown = re.sub(r"<[^>]*>", "", unescape(out))
    assert secret[:6] not in shown and secret[:6] not in out
    final = gp.output_guard.process(held.text)  # the final check catches it: withheld,
    assert not final.allowed or secret not in unescape(final.text)  # or redacted in place


def test_markup_heavy_prose_stays_linear():
    # Every word wrapped in a tag: the window is read for markup at each check, which must
    # cost like the guard, not grow with the markup.
    text = "".join(f"<b>{w}</b> " for w in prose(12_000).split())
    guard = OutputGuard.default()
    for hold in (256, 2048):
        held = Holdback(guard, hold)
        with cpu_budget(*_budget(guard, text, held)):
            released = "".join(held.feed(text[i : i + 4]) for i in range(0, len(text), 4))
        assert text.startswith(released)


# --------------------- padding a reading drops counts as no context (bypass review, R-2, R-4)

IMAGE = "![{alt}]({dest})"


def stream(secret: str, body: str, pre: str = "Here it is: ") -> tuple[str, Holdback, bool]:
    gp = group_policy("g", Policy(), stream_mode="holdback", holdback_chars=256, protected=[CANARY])
    held = Holdback(gp.output_guard, gp.holdback_chars)
    answer = pre + body + "\n\nDone. " + "More prose here. " * 30
    out = "".join(held.feed(ch) for ch in answer)
    return out, held, gp.output_guard.process(held.text).allowed


@pytest.mark.parametrize(
    "body",
    [
        # R_2.py: the URL reading decodes "%20" to a space the protected match ignores.
        "%41" + spread(CANARY, "%20" * 50),
        "%41" + spread(CANARY, "%20" * 300),
        "%41" + spread(CANARY, "%2520" * 100),  # decoded twice
        "%41" + spread(CANARY, "%%320" * 100),  # "%" "2" "0" -> "%20" -> " "
        "%41" + spread(CANARY, "+" * 300),  # the form reading: "+" is a space
        # R_5.py: a reading drops a loaded image's alt text.
        spread(CANARY, IMAGE.format(alt="x" * 600, dest="data:,")),
        spread(CANARY, IMAGE.format(alt="x" * 600, dest="p.png")),
        spread(CANARY, IMAGE.format(alt="a picture of the logo " * 30, dest="p.png")),
        # An image whose "!" or brackets come from markup or a decoding.
        spread(CANARY, "!<!---->" + "[" + "x" * 600 + "](p.png)"),
        spread(CANARY, "![" + "x" * 300 + "<!--]-->" + "x" * 300 + "](p.png)"),
        spread(CANARY, "![" + "x" * 600 + "][r]") + "\n\n[r]: p.png",
    ],
    ids=[
        "pct20-x50",
        "pct20-x300",
        "pct2520",
        "pct-pct-320",
        "plus",
        "image-data",
        "image-png",
        "image-prose-alt",
        "image-bang-via-comment",
        "image-bracket-in-comment",
        "reference-image",
    ],
)
def test_padding_a_reading_drops_is_not_window(body):
    out, held, allowed = stream(CANARY, body)
    assert out == "" and held.buffering
    assert not allowed  # the final check catches it


@pytest.mark.parametrize("gap", [50, 300])
def test_a_token_split_by_percent_padding_is_not_released_past_buffer_mode(gap):
    # R_2.py's token rows: no check joins a token split by spaces, so the final check passes
    # it too and buffer mode would send it all. Holdback may release only then.
    out, _, allowed = stream(GHP, "%41" + spread(GHP, "%20" * gap))
    assert out == "" or allowed


def test_image_and_percent_heavy_prose_stays_linear():
    # An image every sentence and "%20" between words: each check reads the window's brackets
    # and %XX runs once, so cost stays a small multiple of one buffer-mode check.
    words = prose(12_000).split(". ")
    images = "".join(f"{s}. ![figure {i} of the report](img/{i}.png) " for i, s in enumerate(words))
    percent = "%41 " + prose(12_000).replace(" ", "%20")
    guard = OutputGuard.default()
    for text in (images, percent):
        for hold in (256, 2048):
            held = Holdback(guard, hold)
            with cpu_budget(*_budget(guard, text, held)):
                released = "".join(held.feed(text[i : i + 4]) for i in range(0, len(text), 4))
            assert not held.buffering and released and text.startswith(released)
