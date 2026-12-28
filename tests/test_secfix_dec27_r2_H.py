"""Dec 27 round 2, lane H: records that cannot be rendered do not stop a SIEM feed."""

from __future__ import annotations

import time

import pytest

from agentsec.middleware.cef import format_cef
from agentsec.middleware.siem import (
    MAX_CONSECUTIVE_REJECTS,
    BackgroundSink,
    CefFileSink,
    RecordRejected,
)

HUGE = 10**5000  # past the digit limit of str(): no format can render it


def _record(seq, **data):
    return {"seq": seq, "event": "tool_decision", "data": {"verdict": "deny", **data}}


class Endpoint:
    """Renders to a real CEF file, then answers like a collector."""

    def __init__(self, path, answer=None):
        self.file, self.answer, self.seen = CefFileSink(path), answer, []

    def write(self, record):
        self.file.write(record)
        if self.answer:
            raise self.answer
        self.seen.append(record["seq"])


@pytest.fixture
def feed(tmp_path):
    made = []

    def start(answer=None):
        endpoint = Endpoint(tmp_path / "out.cef", answer)
        made.append(BackgroundSink(endpoint, sleep=lambda s: time.sleep(0.005)))
        return endpoint, made[-1]

    yield start
    for sink in made:
        sink.close(0.2)


@pytest.mark.parametrize(
    ("reasons", "shown"),
    [
        (5, "cs2=5 "),
        (True, "cs2=True "),
        (-1.5, "cs2=-1.5 "),
        ("no", "cs2=no "),
        ({"a": 1}, "cs2={"),
        (["a", 2], "cs2=a; 2 "),
        (("a", "b"), "cs2=a; b "),
    ],
)
def test_cef_shows_reasons_that_are_not_a_list(reasons, shown):
    line = format_cef(_record(1, reasons=reasons))
    assert shown in line and "cs2Label=reasons" in line


def test_a_long_run_of_records_that_cannot_be_rendered_does_not_stop_the_feed(feed):
    endpoint, sink = feed()
    bad = MAX_CONSECUTIVE_REJECTS * 3
    for seq in range(bad):
        sink.write(_record(seq, n=HUGE))
    sink.write(_record(bad))
    assert sink.drain(10)
    assert endpoint.seen == [bad] and sink.dropped == bad


def test_records_that_cannot_be_rendered_do_not_hide_a_misconfigured_collector(feed):
    """They neither count as its refusals nor reset the count."""
    endpoint, sink = feed(RecordRejected("400"))
    for seq in range(MAX_CONSECUTIVE_REJECTS + 5):
        sink.write(_record(2 * seq, n=HUGE))
        sink.write(_record(2 * seq + 1))
    assert not sink.drain(1)
    # The 10 it refused, and the 11 unreadable ones up to the record it now keeps.
    assert sink.dropped == 2 * MAX_CONSECUTIVE_REJECTS + 1
    assert sink.backlog == 9 and endpoint.seen == []
