"""Lane B pass 2, S-8: a timed-out argument or output check stops using CPU within one scan of
a decoded reading, however many readings the text has (validators' checkpoint() calls)."""

from __future__ import annotations

import contextvars
import json
import threading
import time

import pytest

from agentsec.gateway.policyset import group_policy
from agentsec.middleware.cancel import CANCEL, Cancelled
from agentsec.middleware.validators import argument_text
from agentsec.sandbox.policy import Policy
from tests.timing import BUDGET_SCALE


def _json_escaped_pct_lines(n: int) -> str:
    """Reviewer S's worst case (S_4): about two minutes of CPU at 200k before the fix."""
    out, i, size = [], 0, 0
    while size < n:
        line = f"q{i}=x+y+%5A\\u0041&amp;\\\\u0042\n"
        out.append(line)
        size += len(line)
        i += 1
    return "".join(out)[:n]


def _run(text: str, deadline: float) -> tuple[BaseException | None, float, float]:
    """The argument guard on ``text`` in a worker thread whose CANCEL is set after ``deadline``
    seconds; returns what it raised, the wall time it ran and the time it ran past the deadline."""
    guard = group_policy("g", Policy(), protected=["ZEBRA-CANARY-7f3a9b"]).argument_guard
    stop = threading.Event()
    ctx = contextvars.copy_context()
    ctx.run(CANCEL.set, stop)
    raised: list[BaseException] = []

    def work() -> None:
        try:
            guard.process(argument_text(json.dumps({"u": text}), {"u": text}))
        except BaseException as exc:  # noqa: BLE001 - the test reports what the check raised
            raised.append(exc)

    worker = threading.Thread(target=lambda: ctx.run(work), daemon=True)
    start = time.monotonic()
    worker.start()
    worker.join(deadline)
    stop.set()
    fired = time.monotonic()
    worker.join(60)
    end = time.monotonic()
    assert not worker.is_alive(), "the check ran on for a minute after it was cancelled"
    return (raised[0] if raised else None), end - start, end - fired


# 60k escapes to a 188k argument: the longest one still read (past the 200k scan limit it is
# blocked at once, see below).
@pytest.mark.parametrize("size", [60_000], ids=["60k"])
def test_a_timed_out_check_on_the_worst_case_stops_within_one_scan(size):
    exc, _, overrun = _run(_json_escaped_pct_lines(size), deadline=0.3)
    assert isinstance(exc, Cancelled)
    # redact.py checks CANCEL before each rule, so the overrun is at most one rule's scan of the
    # argument: measured 0-15 ms on a laptop (it was ~22 s, one whole scan, before).
    assert overrun < 1.5 * BUDGET_SCALE, f"ran {overrun:.3f} s past the deadline"


def test_an_argument_past_the_scan_limit_is_blocked_without_decoding_it():
    text = _json_escaped_pct_lines(200_000)
    guard = group_policy("g", Policy(), protected=["ZEBRA-CANARY-7f3a9b"]).argument_guard
    start = time.monotonic()
    result = guard.process(argument_text(json.dumps({"u": text}), {"u": text}))
    assert not result.allowed
    assert time.monotonic() - start < 1.5 * BUDGET_SCALE  # was 6 s


def test_an_unset_cancel_changes_nothing():
    exc, _, _ = _run("a short ordinary argument", deadline=30.0)
    assert exc is None
