"""ToolGuard(approval_timeout_s=...): an approver that does not answer in time refuses the call."""

from __future__ import annotations

import asyncio
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from agentsec.middleware import AuditLogger, MemorySink
from agentsec.sandbox import Policy, Session, ToolGuard
from agentsec.sandbox.guard import _CALL_ID
from agentsec.types import ToolCall

POLICY = Policy.from_dict({"tools": {"pay": {"require_approval": True, "args": {}}}})
CALL = ToolCall("pay", {})


def approvals(sink):
    return [r["data"]["approved"] for r in sink.records if r["event"] == "approval"]


def test_a_sync_approver_that_hangs_refuses_the_call_in_time():
    release, sink, asked = threading.Event(), MemorySink(), []

    def hang(call, decision):
        asked.append(time.monotonic())
        return release.wait(10)

    guard = ToolGuard(POLICY, approver=hang, audit=AuditLogger(sink), approval_timeout_s=0.05)
    decision = guard.authorize(CALL)
    answered = time.monotonic()
    release.set()  # its late True is ignored
    # Timed from the moment the approver was asked: the timeout's own bound, not the call's
    # other work (a cold process's first audit record once cost seconds here).
    assert asked and answered - asked[0] < 2
    assert not decision.allowed
    assert "approver failed (TimeoutError); refused" in decision.reasons
    assert approvals(sink) == [False]


def test_an_async_approver_that_hangs_is_cancelled():
    cancelled = []

    async def hang(call, decision):
        try:
            await asyncio.sleep(10)
        except asyncio.CancelledError:
            cancelled.append(True)
            raise
        return True

    guard = ToolGuard(POLICY, approver=hang, approval_timeout_s=0.05)
    decision = asyncio.run(guard.aauthorize(CALL))
    assert not decision.allowed and cancelled == [True]
    assert "approver failed (TimeoutError); refused" in decision.reasons


def test_a_slow_sync_approver_in_aauthorize_times_out():
    release = threading.Event()
    guard = ToolGuard(POLICY, approver=lambda c, d: release.wait(30), approval_timeout_s=0.05)
    started = time.monotonic()
    decision = asyncio.run(guard.aauthorize(CALL))
    took = time.monotonic() - started
    release.set()
    assert not decision.allowed
    assert took < 15  # nor does the loop wait for the abandoned thread when it ends


def _small_pool():
    """The default executor of a small container, made smaller: 2 threads."""
    asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(2))


@pytest.mark.parametrize("role", ["approver", "policy_hook"])
def test_pending_questions_do_not_hold_up_other_sessions(role):
    """Each blocked approver (or hook) held a thread of the pool the guard's own checks need."""
    release, asked = threading.Event(), threading.Semaphore(0)

    def ask(call, decision):
        if call.name == "read":
            return True
        asked.release()
        return release.wait(60)

    tools = {"pay": {"require_approval": role == "approver", "args": {}}, "read": {"args": {}}}
    guard = ToolGuard(Policy.from_dict({"tools": tools}), **{role: ask})

    async def main():
        _small_pool()
        pending = [asyncio.create_task(guard.aauthorize(CALL, Session())) for _ in range(8)]
        try:
            for _ in range(1000):
                if asked._value >= len(pending):
                    break
                await asyncio.sleep(0.01)
            read = guard.aauthorize(ToolCall("read", {}), Session())
            other = await asyncio.wait_for(read, 20)
        finally:
            release.set()
        return other, await asyncio.gather(*pending)

    other, answered = asyncio.run(main())
    assert other.allowed and all(d.allowed for d in answered)


@pytest.mark.parametrize("role", ["approver", "policy_hook"])
def test_more_hung_questions_than_pool_threads_are_all_refused_in_time(role):
    release = threading.Event()
    limit = {"approver": "approval_timeout_s", "policy_hook": "policy_hook_timeout_s"}[role]
    policy = POLICY if role == "approver" else Policy.from_dict({"tools": {"pay": {"args": {}}}})
    guard = ToolGuard(policy, **{role: lambda c, d: release.wait(60), limit: 0.2})

    async def main():
        _small_pool()
        try:
            calls = [guard.aauthorize(CALL, Session()) for _ in range(8)]
            return await asyncio.wait_for(asyncio.gather(*calls), 20)
        finally:
            release.set()

    decisions = asyncio.run(main())
    assert all("(TimeoutError); refused" in d.reasons[-1] for d in decisions)


@pytest.mark.parametrize("limit", [None, 30])
@pytest.mark.parametrize("use_async", [False, True])
def test_a_sync_approver_sees_the_id_of_the_call(use_async, limit):
    """``WebhookApprover`` writes it on its record, which ties the answer to the call."""
    seen, sink = [], MemorySink()

    def approver(call, decision):
        seen.append(_CALL_ID.get())
        return True

    guard = ToolGuard(POLICY, approver=approver, audit=AuditLogger(sink))
    guard.approval_timeout_s = limit  # a profile may set one where none is given
    if use_async:
        asyncio.run(guard.aauthorize(CALL))
    else:
        guard.authorize(CALL)
    (request,) = [r for r in sink.records if r["event"] == "tool_request"]
    assert seen == [request["data"]["call_id"]] and seen[0]


@pytest.mark.parametrize("error", [StopIteration, RuntimeError, asyncio.InvalidStateError])
def test_an_approver_that_raises_refuses_in_the_async_api_too(error):
    def boom(call, decision):
        raise error

    guard = ToolGuard(POLICY, approver=boom)
    guard.approval_timeout_s = None  # an error that got lost would hang the call
    decision = asyncio.run(asyncio.wait_for(guard.aauthorize(CALL), 20))
    assert not decision.allowed and "approver failed" in decision.reasons[-1]


def test_a_cancelled_call_ignores_the_late_answer():
    release, asked, done = threading.Event(), threading.Event(), threading.Event()
    ran = []

    def approver(call, decision):
        asked.set()
        release.wait(30)
        done.set()
        return True

    guard = ToolGuard(POLICY, approver=approver)

    async def main():
        task = asyncio.create_task(guard.aexecute(CALL, lambda: ran.append(1), Session()))
        while not asked.is_set():
            await asyncio.sleep(0.01)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        release.set()
        while not done.is_set():
            await asyncio.sleep(0.01)
        await asyncio.sleep(0.05)

    asyncio.run(asyncio.wait_for(main(), 30))
    assert ran == []


def test_answers_in_time_still_count():
    assert (
        ToolGuard(POLICY, approver=lambda c, d: True, approval_timeout_s=5).authorize(CALL).allowed
    )
    assert (
        not ToolGuard(POLICY, approver=lambda c, d: "y", approval_timeout_s=5)
        .authorize(CALL)
        .allowed
    )  # only True approves, with or without a limit

    def boom(c, d):
        raise RuntimeError("approval service down")

    decision = ToolGuard(POLICY, approver=boom, approval_timeout_s=5).authorize(CALL)
    assert "approver failed (RuntimeError); refused" in decision.reasons


@pytest.mark.parametrize("bad", [0, -1, float("inf"), float("nan"), True, "5"])
def test_the_limit_must_be_a_positive_finite_number(bad):
    with pytest.raises(ValueError):
        ToolGuard(POLICY, approval_timeout_s=bad)
