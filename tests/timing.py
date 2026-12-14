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
