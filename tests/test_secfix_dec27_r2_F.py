"""Gateway fixes of Dec 27, round 2: the commit re-check off the event loop, tools listed again
by the gateway itself, one hanging upstream, withheld results and folded header lines."""

from __future__ import annotations

import asyncio
import copy
import threading

import pytest

from agentsec.sandbox import Policy, Session, ToolGuard, argchecks
from agentsec.types import ToolCall

# --------------------------------------------------------------- r2-F1: the commit re-check


@pytest.mark.parametrize("flag", ["returns_untrusted", "returns_sensitive"])
def test_a_slow_commit_check_stalls_neither_the_loop_nor_other_sessions(monkeypatch, flag):
    policy = Policy.from_dict(
        {
            "tools": {
                "read": {flag: True},
                "post": {"public_sink": True, "args": {"q": {"type": "string"}}},
            },
            "flow": {"value_labels": flag == "returns_untrusted"},
        }
    )
    busy, other = Session(), Session()
    in_commit, release = threading.Event(), threading.Event()
    recorded = []

    async def hook(call, decision):  # a result comes back between the check and the commit
        if call.arguments["q"].startswith("big"):
            guard.record_result("read", "carlos.mendez@corp.example", busy)
            recorded.append(True)
        return True

    guard = ToolGuard(policy, policy_hook=hook)
    real = argchecks.value_fingerprints

    def slow(value, inner=None, *args, **kwargs):
        if recorded and inner is not None and "big" in str(value):
            in_commit.set()
            assert release.wait(20), "the commit check held up the event loop"
        return real(value, inner, *args, **kwargs)

    guard.record_result("read", "first page 4471-9023-5518", busy)
    guard.record_result("read", "first page 4471-9023-5518", other)
    monkeypatch.setattr(argchecks, "value_fingerprints", slow)

    async def main():
        big = asyncio.create_task(
            guard.aauthorize(ToolCall("post", {"q": "big carlos.mendez@corp.example"}), busy)
        )
        assert await asyncio.to_thread(in_commit.wait, 20)
        if busy.flow is not None:
            assert busy.flow.state[0] > 0  # what the gateway's sweep reads on the loop
        sent = await asyncio.wait_for(guard.aauthorize(ToolCall("post", {"q": "hi"}), other), 10)
        assert not big.done()
        release.set()
        return sent, await big

    sent, leak = asyncio.run(main())
    assert sent.allowed
    assert not leak.allowed and "recorded before the call was committed" in leak.reasons[0]


def test_a_value_recorded_while_the_arguments_are_hashed_is_checked_at_commit(monkeypatch):
    from agentsec.sandbox import guard as guard_module

    policy = {
        "read": {"returns_sensitive": True},
        "post": {"public_sink": True, "args": {"q": {"type": "string"}}},
    }
    guard = ToolGuard(Policy.from_dict({"tools": policy, "flow": {"value_labels": False}}))
    session, late = Session(), ["carlos.mendez@corp.example"]
    guard.record_result("read", "4471-9023-5518", session)
    real = guard_module._arguments_digest

    def digest(arguments):
        if late:
            guard.record_result("read", late.pop(), session)
        return real(arguments)

    monkeypatch.setattr(guard_module, "_arguments_digest", digest)
    call = ToolCall("post", {"q": "to carlos.mendez@corp.example"})
    assert not guard.authorize(call, session).allowed


def test_a_session_is_still_copied():
    session = Session()
    session.mark_untrusted("web")
    twin = copy.deepcopy(session)
    assert twin == session and twin.lock is not session.lock
