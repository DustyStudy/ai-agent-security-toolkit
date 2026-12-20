"""AuditLogger.log on a large text costs a small multiple of one redact_text on it. The CLI
value pass rescanned words on each line (islice past every earlier word, then on past lines of
skipped words), so a 200k text of short lines took ~20x a redact_text call or worse."""

from __future__ import annotations

import time
from collections.abc import Callable

import pytest

from agentsec.middleware.audit import AuditLogger, MemorySink
from agentsec.middleware.redact import redact_text


def _cpu(fn: Callable[[], object]) -> float:
    # Best of three: a ratio of CPU times, no wall-clock bound.
    best = float("inf")
    for _ in range(3):
        start = time.process_time()
        fn()
        best = min(best, time.process_time() - start)
    return best


@pytest.mark.parametrize(
    ("text", "bound"),
    [
        (("password,a\n" + "b,c\n" * 50_000)[:200_000], 3),
        (("| password |\n|---|\n" + "| a |\n" * 40_000)[:200_000], 3),
        # Lines of only skipped words (VAR=x, a bare prompt) ran on into the next lines (old
        # code: hundreds of times redact_text). redact_text is cheap here, so the per-line CLI
        # pass alone is ~3-4x it.
        (("password=x\n" + "A=1\n" * 50_000)[:200_000], 10),
        (("password\n" + "$\n" * 100_000)[:200_000], 10),
    ],
    ids=["csv", "md_table", "env_lines", "prompt_lines"],
)
def test_log_costs_a_small_multiple_of_redact_text(text: str, bound: int) -> None:
    redact = _cpu(lambda: redact_text(text, max_scan_chars=len(text), raw=True))
    log = _cpu(lambda: AuditLogger(MemorySink()).log("prompt", text=text))
    assert log <= bound * redact, f"log {log:.3f}s vs redact_text {redact:.3f}s"
