"""Holdback streaming: guard work per stream is linear at any window, and checking in steps
never releases text a passing window check did not cover with ``hold`` of right context."""

from __future__ import annotations

import random
import time

import pytest

from agentsec.gateway.holdback import Holdback
from agentsec.middleware.validators import OutputGuard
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


@pytest.mark.parametrize("hold", [256, 2048])
def test_streaming_prose_costs_a_small_multiple_of_buffer_mode(hold):
    # Every 4-character token used to rerun the whole guard on a ~3 * hold window: 100-200x
    # buffer mode at hold 256, ~1100x at 2048 (20 s and minutes of CPU for one 16 KB answer).
    # Checking once per max(64, hold // 4) visible characters is ~13x (window / step). The
    # budget is 25x buffer (doubled again by BUDGET_SCALE), floor 0.5 s for a fast machine.
    text = prose(16_000)
    guard = OutputGuard.default()
    start = time.thread_time()
    guard.process(text)  # buffer mode: one check of the whole answer
    base = time.thread_time() - start
    held = Holdback(guard, hold)
    with cpu_budget(max(25 * base, 0.5), f"vs buffer mode {base:.3f}s"):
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
