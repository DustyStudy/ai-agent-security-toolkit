"""A tool result of very many distinct strings fails closed quickly instead of costing minutes."""

from __future__ import annotations

import time

import pytest

from agentsec import profiles
from agentsec.sandbox import Policy, Session, ToolGuard, argchecks

TOOLS = {"read": {"returns_untrusted": True, "args": {"q": {"type": "string"}}}}


def test_record_strings_stops_past_the_cap():
    with pytest.raises(argchecks.Unreadable):
        argchecks.record_strings([str(i) for i in range(argchecks.MAX_RECORD_STRINGS + 1)])
    assert len(argchecks.record_strings(["a", "b"])) == 2


def test_a_result_of_many_distinct_strings_is_recorded_as_overflow_quickly(monkeypatch):
    monkeypatch.delenv(profiles.ENV, raising=False)
    guard = ToolGuard(Policy.from_dict({"tools": TOOLS}))  # balanced: DLP on results, labels on
    session = Session()
    hostile = {"items": [f"v{i}" for i in range(argchecks.MAX_RECORD_STRINGS * 5)]}
    start = time.process_time()
    guard.record_result("read", hostile, session)
    # Without the cap this is ~30 s of CPU; with it, one pass that stops at the cap.
    assert time.process_time() - start < 10.0
    assert session.sensitive_overflow is True  # fails closed: every later sink is suspect
    assert session.flow is not None and session.flow.state[1].untrusted  # labels overflow too
