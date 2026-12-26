"""Dec 25 review: a data-flow answer remembered in the session was reused by another guard.

The memo was keyed by the call and what the session had recorded, not by the rule's flags, so
a guard that treats the tool as a public sink got the first guard's "no hit".
"""

from __future__ import annotations

import pytest

from agentsec.sandbox import Policy, Session, ToolGuard
from agentsec.types import ToolCall

SENSITIVE = "customer Jane Doe owes 1234.56 on account 99-887-766"


def _guard(flow, **send):
    tools = {
        "crm": {"returns_sensitive": True, "returns_untrusted": True},
        "send": {"args": {"body": {"type": "string"}}, **send},
    }
    return ToolGuard(Policy.from_dict({"tools": tools, **flow}))


@pytest.mark.parametrize("flow", [{}, {"flow": {"value_labels": True}}], ids=["dataflow", "labels"])
def test_second_guard_checks_the_call_itself(flow):
    inner = _guard(flow, side_effects=True)
    outer = _guard(flow, public_sink=True)
    call = ToolCall(name="send", arguments={"body": f"fyi: {SENSITIVE}"})

    def session():
        s = Session()
        inner.record_result("crm", SENSITIVE, s)
        s.record_sensitive("crm", "an unrelated value: 4417-1234-5678", any_sink=True)
        s.tainted = False  # only the data-flow answer decides here
        return s

    alone = outer.evaluate(call, session())
    assert not alone.allowed  # control: on its own the outer guard stops it
    shared = session()
    inner.evaluate(call, shared)
    after = outer.evaluate(call, shared)
    assert (after.verdict, after.reasons) == (alone.verdict, alone.reasons)
