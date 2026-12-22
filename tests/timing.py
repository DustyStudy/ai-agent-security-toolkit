"""CPU-time budgets for the linear-time guards: they catch a quadratic blowup (minutes), not a
slow runner (seconds)."""

from __future__ import annotations

import os
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager

# GitHub Actions sets CI=true; its runners are 2-3x slower than a dev machine, and noisy.
# A dev machine running the full suite next to other work still inflates thread CPU time
# (clock throttling, shared caches) to ~3x a quiet run; quadratic cost is still minutes over.
BUDGET_SCALE = 3.0 if os.environ.get("CI") else 2.0


@contextmanager
def cpu_budget(
    seconds: float, what: object = "", clock: Callable[[], float] = time.thread_time
) -> Iterator[None]:
    """Assert the block used less than ``seconds`` (times BUDGET_SCALE) of CPU time.

    The default clock is this thread's CPU time, which other processes on the machine cannot
    inflate. Pass ``clock=time.process_time`` when the code under test hands its work to another
    thread of this process.
    """
    start = clock()
    yield
    elapsed = clock() - start
    assert elapsed < seconds * BUDGET_SCALE, f"{elapsed:.2f}s CPU over {seconds}s budget {what}"


def per_call_cpu(
    fn: Callable[[], object],
    min_total_s: float = 0.1,
    rounds: int = 3,
    clock: Callable[[], float] = time.thread_time,
) -> float:
    """CPU seconds one ``fn()`` call takes: best of ``rounds``, each repeating ``fn`` until it
    has used ``min_total_s``. Windows' thread clock ticks every 15.6 ms, so one short call reads
    0 or one whole tick; compare these per-call numbers, not single readings, in ratio checks.
    """
    best = float("inf")
    for _ in range(rounds):
        calls, start = 0, clock()
        while True:
            fn()
            calls += 1
            used = clock() - start
            if used >= min_total_s:
                break
        best = min(best, used / calls)
    return best
