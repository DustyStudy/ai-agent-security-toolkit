"""Cooperative cancellation of a check run in a worker thread.

The caller (LiteLLM's hook glue, the gateway's outbound DLP deadline) sets :data:`CANCEL` to an
Event in the check's context and sets the Event once it stops waiting. Long loops call
:func:`checkpoint`, which raises :class:`Cancelled` from then on, so an abandoned check stops
using CPU instead of running to the end.
"""

from __future__ import annotations

import contextvars
import threading
from collections.abc import Iterator
from contextlib import contextmanager

CANCEL: contextvars.ContextVar[threading.Event | None] = contextvars.ContextVar(
    "agentsec_cancel", default=None
)


class Cancelled(Exception):
    """The caller stopped waiting for this check."""


def checkpoint() -> None:
    """Raise :class:`Cancelled` if this check was abandoned. Cheap: call it inside long loops."""
    stop = CANCEL.get()
    if stop is not None and stop.is_set():
        raise Cancelled


@contextmanager
def uncancelled() -> Iterator[None]:
    """For the record of a decision already made: written even when the check's time is up.
    Only around a short write, never around a scan."""
    token = CANCEL.set(None)
    try:
        yield
    finally:
        CANCEL.reset(token)
