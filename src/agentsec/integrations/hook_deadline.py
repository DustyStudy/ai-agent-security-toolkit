"""A deadline for the Claude Code hooks: past it the process exits 2, which blocks the call.

Claude Code kills a hook that outlives the hook timeout in its settings and lets the tool call
through. The watchdog does not wait for the main thread: it writes one line to stderr and ends
the process. It is a thread, though, and ``re`` keeps the GIL: a match already running delays
it until that match returns. So the patterns must stay linear, and a tool-result scan is marked
on disk before it starts (``claude_code.pending_scan``), for a hook killed before the watchdog
could run.
"""

from __future__ import annotations

import math
import os
import sys
import threading
from collections.abc import Callable

DEFAULT_S = 30.0  # below Claude Code's default hook timeout
ENV = "AGENTSEC_HOOK_DEADLINE_S"
_ON_EXPIRE_S = 1.0  # longest wait for the best-effort step before exiting


def seconds(flag: float | None) -> float:
    """The deadline: ``--deadline``, else ``$AGENTSEC_HOOK_DEADLINE_S``, else 30 s."""
    raw: object = flag if flag is not None else os.environ.get(ENV) or DEFAULT_S
    try:
        value = float(raw)  # type: ignore[arg-type]
    except ValueError:
        value = math.nan
    if not (math.isfinite(value) and value > 0):
        where = "--deadline" if flag is not None else ENV
        raise ValueError(f"{where} must be a finite number of seconds above 0, not {raw!r}")
    return value


class Watchdog:
    """Exits the process with code 2 once ``limit_s`` passes, unless a decision is claimed."""

    def __init__(self, limit_s: float, command: str) -> None:
        self.on_expire: Callable[[], None] | None = None  # best effort, given _ON_EXPIRE_S
        self._limit_s, self._command = limit_s, command
        self._lock = threading.Lock()
        self._done = False
        self._timer = threading.Timer(limit_s, self._expire)
        self._timer.daemon = True
        self._timer.start()

    def claim(self) -> bool:
        """Call before writing a decision. True: the watchdog will never fire. False: it
        fired first and the process is exiting with code 2."""
        with self._lock:  # held by an expiring watchdog until the process ends
            if self._done:
                return False
            self._done = True
        self._timer.cancel()
        return True

    def _expire(self) -> None:
        with self._lock:  # kept until os._exit: a decision can no longer be written
            if self._done:
                return
            self._done = True
            if self.on_expire is not None:
                step = threading.Thread(target=self.on_expire, daemon=True)
                step.start()
                step.join(_ON_EXPIRE_S)
            try:
                line = f"agentsec {self._command}: blocked, deadline of {self._limit_s:g} s passed"
                sys.stderr.write(line + "\n")
                sys.stderr.flush()
            except BaseException:  # noqa: BLE001, S110 - stderr is gone; the exit code blocks
                pass
            os._exit(2)
