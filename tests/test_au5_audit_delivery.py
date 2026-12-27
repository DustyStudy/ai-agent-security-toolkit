"""NIST SP 800-53 AU-5: a failing anchor shows, and a SIEM feed loses nothing over a restart."""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import gc
import json
import os
import threading
import time
from pathlib import Path

import pytest

from agentsec import _files, metrics
from agentsec.gateway import Gateway
from agentsec.gateway.config import ConfigError
from agentsec.middleware import anchor, audit, siem
from agentsec.middleware.anchor import Anchoring, WormDirAnchor, generate_signing_key
from agentsec.middleware.audit import (
    AuditLogger,
    FileSink,
    MemorySink,
    RetrySink,
    TeeSink,
    verify_file,
)
from agentsec.middleware.cef import format_cef, severity
from agentsec.middleware.ocsf import to_ocsf
from agentsec.middleware.siem import BackgroundSink, CefFileSink
from tests.test_gateway import FakeUpstream, call, chat, gateway, write_config
from tests.test_gateway_metrics import admin, metric
from tests.timing import BUDGET_SCALE

KEY = bytes(range(32))
DENY = {"verdict": "deny"}


class Store:
    """An anchor that can be down."""

    def __init__(self, up=True):
        self.up, self.got, self.tries = up, [], 0

    def put(self, checkpoint):
        self.tries += 1
        if not self.up:
            raise OSError("https://store.example/?token=not-in-the-log is down")
        self.got.append(checkpoint["seq"])


class Rekor(anchor.RekorAnchor):
    """One that works without a network."""

    def __init__(self):
        self.got = []

    def put(self, checkpoint):
        self.got.append(checkpoint["seq"])


# ------------------------------------------------------------------------- anchoring


def test_a_slow_anchor_does_not_hold_up_other_records():
    started, release = threading.Event(), threading.Event()

    class Slow:
        def put(self, checkpoint):
            started.set()
            release.wait(30)

    log = AuditLogger(MemorySink(), anchoring=Anchoring([Slow()], every=1, interval_s=1e9))
    first = threading.Thread(target=log.log, args=("a",))
    first.start()
    try:
        assert started.wait(10)
        other = threading.Thread(target=log.log, args=("b",))
        other.start()
        other.join(5)
        assert not other.is_alive()  # it waited for the upload
    finally:
        release.set()
        first.join(10)


def test_blocks_during_an_outage_do_not_each_wait_for_the_store():
    entered = threading.Barrier(2)

    class Down(Store):
        def put(self, checkpoint):
            if not self.tries:
                self.tries += 1
                entered.wait(10)
                time.sleep(0.2)  # the other blocks queue behind this attempt
                raise OSError("down")
            super().put(checkpoint)

    down = Down(up=False)
    log = AuditLogger(MemorySink(), anchoring=Anchoring([down], every=10**6, interval_s=1e9))
    blocks = [
        threading.Thread(target=log.log, args=("tool_decision",), kwargs={"verdict": "deny"})
        for _ in range(10)
    ]
    blocks[0].start()
    entered.wait(10)
    for b in blocks[1:]:
        b.start()
    for b in blocks:
        b.join(10)
    assert down.tries == 1  # it was one put for each block
    down.up = True
    assert log.anchoring.anchor(log, wait=True)["seq"] == 9  # shutdown and rotation still try
    log.log("tool_decision", verdict="deny")
    assert down.got == [9, 10]  # and blocks anchor at once again


def test_a_block_that_is_due_retries_after_a_failure():
    now, store = [0.0], Store(up=False)
    anchoring = Anchoring([store], every=10**6, interval_s=60, monotonic=lambda: now[0])
    log = AuditLogger(MemorySink(), anchoring=anchoring)
    log.log("tool_decision", verdict="deny")
    log.log("tool_decision", verdict="deny")
    assert store.tries == 1 and anchoring.failing
    now[0], store.up = 61.0, True
    log.log("tool_decision", verdict="deny")
    assert store.got == [2] and not anchoring.failing


def test_a_signing_error_is_a_failed_anchor_not_a_failed_log():
    private, _ = generate_signing_key()
    anchoring = Anchoring([Store()], signing_key=private, every=1)
    anchoring.signing_key = b"broken since the start"
    before = _library_failures()
    log = AuditLogger(MemorySink(), anchoring=anchoring)
    assert log.log("a")["seq"] == 0
    assert anchoring.failures == 1 and anchoring.failing and anchoring.last is None
    assert _library_failures() == before + 1


def _library_failures():
    return metric(metrics.render(), "agentsec_audit_anchor_failures_total")


def test_one_dead_anchor_of_two_shows_and_only_it_is_retried():
    now, up, dead = [0.0], Store(), Store(up=False)
    anchoring = Anchoring([up, dead], every=1, monotonic=lambda: now[0])
    log = AuditLogger(MemorySink(), anchoring=anchoring)
    log.log("a")
    now[0] = 5.0
    assert anchoring.failing and anchoring.failed == (("Store", "OSError"),)
    assert anchoring.unanchored_s == 5.0 and anchoring.last["seq"] == 0
    assert anchoring.uncovered_s == 0.0  # the good one has every record
    dead.up = True
    assert anchoring.anchor(log)["seq"] == 0
    assert up.got == dead.got == [0]  # the good one is not asked to store it twice
    assert not anchoring.failing and anchoring.unanchored_s == 0.0


def test_records_logged_during_an_upload_stay_unanchored():
    now = [100.0]

    class Racing:
        def put(self, checkpoint):
            if checkpoint["seq"] == 0:
                now[0] += 1
                log.log("b")  # by another request, while this one is uploading

    anchoring = Anchoring([Racing()], every=1, interval_s=1e9, monotonic=lambda: now[0])
    log = AuditLogger(MemorySink(), anchoring=anchoring)
    log.log("a")
    now[0] += 1
    assert anchoring.unanchored_s == anchoring.uncovered_s == 2.0
    anchoring.anchor(log)
    assert anchoring.unanchored_s == anchoring.uncovered_s == 0.0


def test_a_hung_upload_counts_as_failing():
    now, release = [0.0], threading.Event()

    class Hung:
        def put(self, checkpoint):
            release.wait(30)

    anchoring = Anchoring([Hung()], every=1, monotonic=lambda: now[0])
    log = AuditLogger(MemorySink(), anchoring=anchoring)
    stuck = threading.Thread(target=log.log, args=("a",))
    stuck.start()
    try:
        deadline = time.monotonic() + 10
        while anchoring._started is None and time.monotonic() < deadline:
            time.sleep(0.01)
        assert not anchoring.failing
        now[0] = 61.0
        assert anchoring.failing
    finally:
        release.set()
        stuck.join(10)
    assert not anchoring.failing


def test_blocks_are_anchored_at_once_on_the_anchors_that_work():
    """Or, with one of two down, the newest denies could be cut off the log unseen."""
    now, dead, good = [0.0], Store(up=False), Store()
    anchoring = Anchoring([dead, good], every=10**6, interval_s=300, monotonic=lambda: now[0])
    log = AuditLogger(MemorySink(), anchoring=anchoring)
    for at in (0.0, 25.0, 50.0):
        now[0] = at
        log.log("tool_decision", verdict="deny")
    assert good.got == [0, 1, 2] and dead.tries == 1
    assert anchoring.failed == (("Store", "OSError"),) and anchoring.failures == 1
    now[0] = 75.0  # the blocks since then did not put off its retry
    log.log("tool_decision", verdict="deny")
    assert good.got == [0, 1, 2, 3] and dead.tries == 2


def test_a_failed_anchor_is_retried_after_a_minute_without_a_probe():
    """The PDP, LiteLLM and the library have no /readyz poll: the next record retries."""
    now, store = [0.0], Store(up=False)
    anchoring = Anchoring([store], every=10**6, interval_s=300, monotonic=lambda: now[0])
    log = AuditLogger(MemorySink(), anchoring=anchoring)
    log.log("tool_decision", verdict="deny")
    store.up = True
    now[0] = 59.0
    log.log("a")
    assert store.tries == 1
    now[0] = 61.0
    log.log("a")
    assert store.got == [2] and not anchoring.failing


class Hung:
    """An anchor whose put does not return until ``release`` is set."""

    def __init__(self):
        self.tries, self.release = 0, threading.Event()

    def put(self, checkpoint):
        self.tries += 1
        self.release.wait(30)


def _let_go(anchoring, hung):
    hung.release.set()
    _wait_for_handed_over()  # it may not have started its put yet
    for t in list(anchoring._puts.values()):
        t.join(10)


def _wait_for_handed_over():
    for t in threading.enumerate():
        if t.name in ("agentsec-anchor-due", "agentsec-anchor-block"):
            t.join(10)


def test_a_hung_anchor_counts_as_failed_and_holds_up_no_other(monkeypatch):
    monkeypatch.setattr(anchor, "STALLED_S", 0.2)
    hung, good, before = Hung(), Store(), _library_failures()
    anchoring = Anchoring([hung, good], every=1)
    log = AuditLogger(MemorySink(), anchoring=anchoring)
    try:
        log.log("a")
        log.log("b")
        assert good.got == [0, 1]
        assert hung.tries == 1  # no second put, and no second wait, while the first one hangs
        assert anchoring.failed == (("Hung", "TimeoutError"),) and anchoring.failures == 2
        assert _library_failures() == before + 2  # what the PDP shows
    finally:
        _let_go(anchoring, hung)
    log.log("c")
    assert good.got == [0, 1, 2] and hung.tries == 2 and not anchoring.failing


def test_a_put_that_ends_late_still_counts_as_stored(monkeypatch):
    monkeypatch.setattr(anchor, "STALLED_S", 0.2)
    hung = Hung()
    anchoring = Anchoring([hung], every=1)
    log = AuditLogger(MemorySink(), anchoring=anchoring)
    log.log("a")
    assert anchoring.failing and anchoring.last is None and anchoring.uncovered_s > 0
    _let_go(anchoring, hung)
    assert anchoring.uncovered_s == anchoring.unanchored_s == 0.0
    anchoring._last_at -= 61
    assert anchoring.retry_due()  # or an idle gateway would call it failing for good
    assert anchoring.anchor(log)["seq"] == 0  # a write-once store would refuse the same head
    assert hung.tries == 1 and not anchoring.failing and anchoring.unanchored_s == 0.0


def test_a_good_put_counts_at_once_while_another_anchor_hangs():
    """Not after the wait for the hung one, which can be longer than three short intervals."""
    hung, good = Hung(), Store()
    anchoring = Anchoring([hung, good], every=1)
    log = AuditLogger(MemorySink(), anchoring=anchoring)
    stuck = threading.Thread(target=log.log, args=("a",))
    stuck.start()
    try:
        deadline = time.monotonic() + 10
        while (not good.got or anchoring.uncovered_s) and time.monotonic() < deadline:
            time.sleep(0.01)
        time.sleep(0.05)  # an age can be 0 for a while: Windows' clock moves in 16 ms steps
        assert anchoring.uncovered_s == 0.0 < anchoring.unanchored_s
        assert stuck.is_alive()
    finally:
        hung.release.set()
        stuck.join(10)
    assert not anchoring.failing and anchoring.unanchored_s == 0.0


def test_a_block_does_not_wait_for_the_retry_of_a_failed_anchor():
    """Or every denied call waits for S3 to time out, once a minute, while the disk is fine."""
    good, slow, entered = Store(), Hung(), threading.Event()
    slow.put = Store(up=False).put
    anchoring = Anchoring([slow, good], every=10**6, interval_s=1e9)
    log = AuditLogger(MemorySink(), anchoring=anchoring)
    log.log("tool_decision", verdict="deny")
    assert anchoring.failed == (("Hung", "OSError"),)

    def retried(checkpoint):
        entered.set()
        Hung.put(slow, checkpoint)

    slow.put = retried
    retry = threading.Thread(target=anchoring.anchor, args=(log,))
    retry.start()
    try:
        assert entered.wait(10)
        block = threading.Thread(
            target=log.log, args=("tool_decision",), kwargs={"verdict": "deny"}
        )
        block.start()
        block.join(5)
        assert not block.is_alive() and retry.is_alive()
        assert good.got == [0, 1] and slow.tries == 1
        assert anchoring.uncovered_s == 0.0 and anchoring.failing
    finally:
        slow.release.set()
        retry.join(10)
    # The retry stored the head before the block: that is not the newest, nor all there is.
    assert anchoring.last["seq"] == 1
    time.sleep(0.05)  # Windows' clock moves in 16 ms steps
    assert not anchoring.failing and anchoring.unanchored_s > 0
    anchoring.anchor(log)
    assert good.got == [0, 1] and slow.tries == 2 and anchoring.unanchored_s == 0.0


def test_blocks_behind_an_upload_share_the_next_one():
    """Steady traffic moves the head, but one put covers every block that was waiting."""
    entered, release = threading.Event(), threading.Event()

    class Busy(Store):
        def put(self, checkpoint):
            super().put(checkpoint)
            log.log("other traffic")
            entered.set()
            release.wait(30)

    store = Busy()
    log = AuditLogger(MemorySink(), anchoring=Anchoring([store], every=10**6, interval_s=1e9))
    blocks = [
        threading.Thread(target=log.log, args=("tool_decision",), kwargs={"verdict": "deny"})
        for _ in range(10)
    ]
    try:
        blocks[0].start()
        assert entered.wait(10)
        for b in blocks[1:]:
            b.start()
        deadline = time.monotonic() + 10
        while log.checkpoint()["seq"] < 10 and time.monotonic() < deadline:
            time.sleep(0.01)
    finally:
        release.set()
    for b in blocks:
        b.join(10)
    assert store.got == [0, 10]  # it was one put for each block


def test_a_failed_anchor_is_retried_while_blocks_keep_the_others_busy():
    dead, good = Store(up=False), Hung()
    good.release.set()
    anchoring = Anchoring([dead, good], every=10**6, interval_s=1e9)
    log = AuditLogger(MemorySink(), anchoring=anchoring)
    log.log("tool_decision", verdict="deny")
    dead.up = True
    good.release.clear()
    block = threading.Thread(target=log.log, args=("tool_decision",), kwargs={"verdict": "deny"})
    block.start()
    try:
        deadline = time.monotonic() + 10
        while good.tries < 2 and time.monotonic() < deadline:
            time.sleep(0.01)
        anchoring.anchor(log)
        assert dead.got == [1] and block.is_alive()
    finally:
        good.release.set()
        block.join(10)
    assert not anchoring.failing and anchoring.unanchored_s == 0.0


@pytest.mark.parametrize(
    ("every", "event", "data"), [(1, "a", {}), (10**6, "tool_decision", {"verdict": "deny"})]
)
def test_the_event_loop_does_not_wait_for_an_anchor(every, event, data):
    """Neither for a due anchor nor for a block, which the MCP client logs on the loop."""
    slow = Hung()
    store = Store()
    slow_put, slow.put = slow.put, lambda cp: (slow_put(cp), store.put(cp))
    anchoring = Anchoring([slow], every=every, interval_s=1e9)
    log = AuditLogger(MemorySink(), anchoring=anchoring)

    async def main():
        for _ in range(5):
            log.log(event, **data)

    loop = threading.Thread(target=lambda: asyncio.run(main()), daemon=True)
    loop.start()
    try:
        loop.join(10)
        assert not loop.is_alive() and store.got == []
    finally:
        slow.release.set()
    _wait_for_handed_over()
    # The last one is covered too, and those between share its put.
    assert store.got[-1] == 4 and len(store.got) <= 2 and anchoring.unanchored_s == 0.0


def _log(log, on_loop, event, **data):
    async def main():
        log.log(event, **data)

    if on_loop:
        asyncio.run(main())
        _wait_for_handed_over()
    else:
        log.log(event, **data)


@pytest.mark.parametrize("on_loop", [False, True])
@pytest.mark.parametrize("others", [[], [Rekor()]], ids=["alone", "beside Rekor"])
def test_a_block_in_an_outage_is_anchored_without_a_later_record(
    monkeypatch, caplog, on_loop, others
):
    """No probe (PDP, LiteLLM, library) and no traffic: the denies could be cut off unseen."""
    monkeypatch.setattr(anchor, "RETRY_S", 0.05)
    store = Store(up=False)
    anchoring = Anchoring([store, *others], every=10**6, interval_s=1e9)
    log = AuditLogger(MemorySink(), anchoring=anchoring)
    for _ in range(3):
        _log(log, on_loop, "tool_decision", verdict="deny")
    assert caplog.text.count("not anchored yet: trying again") == 1  # one retry, not one a block
    store.up = True
    deadline = time.monotonic() + 10
    while "retry" in anchoring._handed and time.monotonic() < deadline:
        time.sleep(0.01)
    assert not anchoring._handed  # and it ends once the blocks are anchored
    assert store.got == [2] and not anchoring.failing


def test_a_logger_that_is_gone_is_not_retried_for_good(monkeypatch):
    """Or an outage would leave a thread for every logger made in it."""
    monkeypatch.setattr(anchor, "RETRY_S", 0.05)
    anchoring = Anchoring([Store(up=False)], every=10**6, interval_s=1e9)
    log = AuditLogger(MemorySink(), anchoring=anchoring)
    log.log("tool_decision", verdict="deny")
    assert "retry" in anchoring._handed
    del log
    gc.collect()
    deadline = time.monotonic() + 10
    while anchoring._handed and time.monotonic() < deadline:
        time.sleep(0.01)
    assert not anchoring._handed


def test_the_documented_shutdown_call_covers_the_tail_during_an_upload():
    docs = Path(__file__).parents[1] / "docs" / "AUDIT.md"
    assert "Call `logger.anchoring.anchor(logger, wait=True)`" in docs.read_text(encoding="utf-8")
    entered, release = threading.Event(), threading.Event()

    class Slow(Store):
        def put(self, checkpoint):
            entered.set()
            release.wait(30)
            super().put(checkpoint)

    store = Slow()
    logger = AuditLogger(MemorySink(), anchoring=Anchoring([store], every=10**6, interval_s=1e9))

    async def app():
        logger.log("tool_decision", verdict="deny")
        assert await asyncio.to_thread(entered.wait, 10)
        logger.log("a")

    try:
        asyncio.run(app())
        assert logger.anchoring.anchor(logger) is None  # without wait it skips the tail
        threading.Timer(0.05, release.set).start()
        assert logger.anchoring.anchor(logger, wait=True)["seq"] == 1
    finally:
        release.set()
    assert store.got == [0, 1]


@pytest.mark.parametrize(("every", "event", "data"), [(1, "a", {}), (10**6, "tool_decision", DENY)])
def test_without_a_thread_to_spare_the_event_loop_does_not_anchor(
    monkeypatch, caplog, every, event, data
):
    """It could wait there for the upload of another thread. The next record tries again."""
    store = Store()
    log = AuditLogger(MemorySink(), anchoring=Anchoring([store], every=every, interval_s=1e9))

    def refuse(self):
        raise RuntimeError("can't start new thread")

    with monkeypatch.context() as m:
        m.setattr(threading.Thread, "start", refuse)
        _log(log, True, event, **data)
    assert log.anchoring.failures == 0 and "no thread to anchor" in caplog.text
    _log(log, True, event, **data)
    assert store.got == [1] and log.anchoring.unanchored_s == 0.0


def test_an_outage_is_not_retried_nonstop_from_the_event_loop():
    now, store = [0.0], Store(up=False)
    log = AuditLogger(
        MemorySink(), anchoring=Anchoring([store], every=100, monotonic=lambda: now[0])
    )

    async def main(at):
        now[0] = at
        for _ in range(20):
            log.log("a")
            await asyncio.sleep(0.005)
        await asyncio.to_thread(_wait_for_handed_over)

    asyncio.run(main(301.0))
    assert store.tries == 1
    store.up = True
    asyncio.run(main(362.0))
    assert store.got and not log.anchoring.failing


def test_a_failed_worm_write_leaves_nothing_behind(tmp_path, monkeypatch):
    anchor, checkpoint = WormDirAnchor(tmp_path), {"seq": 3, "hash": "h"}
    real = os.fsync

    def full(fd):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(os, "fsync", full)
    with pytest.raises(OSError, match="No space"):
        anchor.put(checkpoint)
    assert list((tmp_path / "default").iterdir()) == []
    monkeypatch.setattr(os, "fsync", real)
    anchor.put(checkpoint)  # the same head can be anchored now
    (path,) = (tmp_path / "default").iterdir()
    assert json.loads(path.read_text()) == checkpoint
    with pytest.raises(FileExistsError):  # and one that is there is never touched
        anchor.put({"seq": 3, "hash": "other"})
    assert json.loads(path.read_text()) == checkpoint


# ------------------------------------------------------------------------- the gateway


def _anchored_gateway(tmp_path, store, now):
    app, sink = gateway(tmp_path)
    app._audit.anchoring = Anchoring([store], every=10**6, interval_s=300, monotonic=lambda: now[0])
    return app, sink


def _poll(app, path="/readyz"):
    """One probe, and the work it started in the background."""
    status, body = admin(app, path)
    if app._anchor_thread is not None:
        app._anchor_thread.join(10)
    return status, json.loads(body) if path == "/readyz" else body


def test_readyz_says_off_without_anchoring(tmp_path):
    app, _ = gateway(tmp_path)
    app._audit.anchoring = None
    assert _poll(app)[1]["audit_anchor"] == "off"
    text = admin(app, "/metrics")[1]
    assert "\nagentsec_gateway_audit_anchor_failures_total 0\n" in text
    assert "\nagentsec_gateway_audit_unanchored_seconds 0.000\n" in text


def test_a_failing_anchor_shows_then_fails_readiness_then_recovers(tmp_path):
    now, store = [0.0], Store(up=False)
    app, sink = _anchored_gateway(tmp_path, store, now)
    assert call(app, body=chat())[0] == 200
    status, body = _poll(app)
    assert (status, body["status"], body["audit_anchor"]) == (200, "ready", "ok")
    assert store.tries == 0  # nothing is due yet

    now[0] = 301.0  # no traffic: the probe alone anchors
    _poll(app)
    assert store.tries == 1
    status, body = _poll(app)  # also writes the record of the failure
    assert (status, body["status"], body["audit_anchor"]) == (200, "ready", "failing")
    text = admin(app, "/metrics")[1]
    assert metric(text, "agentsec_gateway_audit_anchor_failures_total") == 1
    assert metric(text, "agentsec_gateway_audit_unanchored_seconds") == 301
    (record,) = [r for r in sink.records if r["event"] == "audit_anchor_failed"]
    assert record["data"] == {"anchors": ["Store"], "errors": ["OSError"], "failures": 1}
    assert severity("audit_anchor_failed", record["data"]) == 5
    _poll(app)
    assert store.tries == 1  # a probe every few seconds is not a put every few seconds

    now[0] = 899.0
    assert _poll(app)[0] == 200
    now[0] = 901.0  # three intervals
    status, body = _poll(app)
    assert (status, body["status"], body["audit_anchor"]) == (503, "audit_unanchored", "failing")

    store.up = True
    now[0] += 61  # taken out of rotation, so no request will retry it
    _poll(app)
    status, body = _poll(app)
    assert (status, body["status"], body["audit_anchor"]) == (200, "ready", "ok")
    assert store.got == [sink.records[-1]["seq"]]


def test_only_an_outage_of_every_anchor_fails_readiness(tmp_path):
    """Or a third party's outage (public Rekor) stops every replica while S3 is healthy."""
    now, good, other = [0.0], Store(), Store(up=False)
    app, sink = _anchored_gateway(tmp_path, good, now)
    app._audit.anchoring.anchors.append(other)
    assert call(app, body=chat())[0] == 200
    for at in range(301, 2102, 300):  # far past three intervals
        now[0] = at
        _poll(app)
        status, body = _poll(app)
        assert (status, body["status"], body["audit_anchor"]) == (200, "ready", "failing")
    text = admin(app, "/metrics")[1]
    assert metric(text, "agentsec_gateway_audit_anchor_failures_total") == other.tries == 7
    assert metric(text, "agentsec_gateway_audit_unanchored_seconds") == 2101  # the alert's signal
    assert [r["event"] for r in sink.records].count("audit_anchor_failed") == 7

    good.up = False  # it took its last checkpoint at 2101
    now[0] = 3000.0
    assert _poll(app)[0] == 200
    now[0] = 3002.0
    status, body = _poll(app)
    assert (status, body["status"], body["audit_anchor"]) == (503, "audit_unanchored", "failing")

    other.up = True  # one that works again is enough
    now[0] += 61
    _poll(app)
    status, body = _poll(app)
    assert (status, body["status"], body["audit_anchor"]) == (200, "ready", "failing")


def test_rekor_alone_does_not_keep_a_gateway_ready(tmp_path):
    """It keeps a hash: `audit verify --checkpoint` has nothing to read for the outage."""

    now, rekor = [0.0], Rekor()
    app, _ = _anchored_gateway(tmp_path, Store(up=False), now)
    app._audit.anchoring.anchors.append(rekor)
    assert call(app, body=chat())[0] == 200
    now[0] = 301.0
    _poll(app)
    assert rekor.got and _poll(app)[0] == 200
    now[0] = 901.0
    status, body = _poll(app)
    assert (status, body["status"]) == (503, "audit_unanchored")


def test_a_probe_does_not_wait_for_the_upload(tmp_path):
    now, release = [0.0], threading.Event()

    class Slow:
        def put(self, checkpoint):
            release.wait(30)

    app, _ = _anchored_gateway(tmp_path, Slow(), now)
    assert call(app, body=chat())[0] == 200
    now[0] = 301.0
    try:
        for _ in range(3):
            assert admin(app, "/readyz")[0] == 200  # would hang here
        assert app._anchor_thread.is_alive() and app._anchor_thread.daemon
        assert [t.name for t in threading.enumerate()].count("agentsec-anchor") == 1
    finally:
        release.set()
        app._anchor_thread.join(10)


def test_a_refusal_on_the_event_loop_does_not_stall_the_gateway(tmp_path):
    """An unauthenticated request, a due anchor and S3 down: /healthz still answers."""
    now, hung, statuses = [0.0], Hung(), []
    app, sink = _anchored_gateway(tmp_path, hung, now)
    now[0] = 301.0

    async def request(path, peer):
        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            if message["type"] == "http.response.start":
                statuses.append(message["status"])

        scope = {"type": "http", "method": "GET", "path": path, "headers": []}
        await app({**scope, "client": (peer, 5555)}, receive, send)

    async def main():
        await request("/v1/models", "203.0.113.9")
        await request("/healthz", "127.0.0.1")

    loop = threading.Thread(target=lambda: asyncio.run(main()), daemon=True)
    loop.start()
    try:
        loop.join(10)
        assert statuses == [401, 200]
    finally:
        _let_go(app._audit.anchoring, hung)
    assert hung.tries == 1 and app._audit.anchoring.last["seq"] == sink.records[-1]["seq"]


def test_no_gateway_request_waits_for_a_due_anchor(tmp_path, monkeypatch):
    """Those logged on a worker thread neither."""
    monkeypatch.setenv("AGENTSEC_AUDIT_ANCHOR_DIR", str(tmp_path / "worm"))
    config = write_config(tmp_path)
    app = Gateway(config, transport=FakeUpstream(), allow_unprotected_header_identity=True)
    anchoring, hung, got = app._audit.anchoring, Hung(), []
    anchoring.anchors[:] = [hung]
    anchoring._last_at -= 301
    client = threading.Thread(target=lambda: got.append(call(app, body=chat())[0]), daemon=True)
    client.start()
    try:
        client.join(10)
        assert got == [200]
    finally:
        _let_go(anchoring, hung)
        app.close(5)


def test_shutdown_does_not_wait_for_a_dead_anchor_to_use_a_good_one(tmp_path):
    now, good, dead = [0.0], Store(), Hung()
    dead_put, dead.put = dead.put, Store(up=False).put
    app, sink = _anchored_gateway(tmp_path, good, now)
    anchoring = app._audit.anchoring
    anchoring.anchors.append(dead)
    assert call(app, body=chat())[0] == 200
    anchoring.anchor(app._audit)
    dead.put = dead_put  # its retry now takes as long as S3 takes to time out
    retry = threading.Thread(target=anchoring.anchor, args=(app._audit,))
    retry.start()
    try:
        deadline = time.monotonic() + 10
        while not dead.tries and time.monotonic() < deadline:
            time.sleep(0.01)
        assert call(app, body=chat())[0] == 200
        app.close(2)
        assert retry.is_alive() and good.got[-1] == sink.records[-1]["seq"]
    finally:
        dead.release.set()
        retry.join(10)


def test_a_hung_anchor_shows_on_the_gateway(tmp_path, monkeypatch):
    monkeypatch.setattr(anchor, "STALLED_S", 0.2)
    now, hung = [0.0], Hung()
    app, sink = _anchored_gateway(tmp_path, hung, now)
    assert call(app, body=chat())[0] == 200
    now[0] = 301.0
    try:
        _poll(app)
        assert _poll(app)[1]["audit_anchor"] == "failing"
        text = admin(app, "/metrics")[1]
        assert metric(text, "agentsec_gateway_audit_anchor_failures_total") == 1
        (record,) = [r for r in sink.records if r["event"] == "audit_anchor_failed"]
        assert record["data"]["errors"] == ["TimeoutError"]
    finally:
        _let_go(app._audit.anchoring, hung)


def test_a_failing_audit_write_does_not_stop_the_anchor_retry(tmp_path, monkeypatch):
    now, store = [0.0], Store(up=False)
    app, sink = _anchored_gateway(tmp_path, store, now)
    assert call(app, body=chat())[0] == 200
    now[0] = 301.0
    _poll(app)

    def full(*args, **kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(app._audit, "log", full)
    store.up = True
    now[0] += 61
    _poll(app)
    assert store.got == [sink.records[-1]["seq"]]  # what is in the log already is protected


# ------------------------------------------------------------------------- feeds and restarts


class Siem:
    def __init__(self, up=True):
        self.up, self.got = up, []

    def write(self, record):
        if not self.up:
            raise OSError("down")
        self.got.append(record)

    @property
    def seqs(self):
        return [r["seq"] for r in self.got]


def _edit(path, seq, relink=False, **fields):
    """Change a record in the log, as someone with write access could."""
    lines = path.read_text().splitlines()
    record = {**json.loads(lines[seq]), **fields}
    if relink:  # the hash too, which breaks the link of the record after it
        record["hash"] = "0" * 64
    lines[seq] = json.dumps(record, sort_keys=True, separators=(",", ":"))
    path.write_text("\n".join(lines) + "\n")


def _feed(tmp_path, target, *, max_bytes=None, **kw):
    path = tmp_path / "audit.jsonl"
    bg = BackgroundSink(
        target,
        journal=path,
        cursor=tmp_path / "audit.jsonl.f.cursor",
        sleep=lambda s: time.sleep(0.01),
        **kw,
    )
    log = AuditLogger(
        TeeSink(FileSink(path, max_bytes=max_bytes), bg), chain_key=KEY, anchoring=None
    )
    bg.hmac_key = lambda: log._head.secret
    return bg, log


def _cursor(tmp_path):
    return json.loads((tmp_path / "audit.jsonl.f.cursor").read_text())


def _run(tmp_path, target, n, *, data=None, **kw):
    """One process: log ``n`` records, then stop."""
    bg, log = _feed(tmp_path, target, **kw)
    records = [log.log("e", n=i, **(data or {})) for i in range(n)]
    if getattr(target, "up", True):
        assert bg.drain(10)
    bg.close(0.2)
    bg._thread.join(30)  # a process that is gone writes no cursor under the next one
    assert not bg._thread.is_alive()
    return bg, records


def test_a_restart_during_an_outage_loses_no_record(tmp_path):
    first = Siem()
    _run(tmp_path, first, 3)
    assert first.seqs == [0, 1, 2]
    down, _ = _run(tmp_path, Siem(up=False), 250)  # more than the queue holds
    assert down.dropped == 0 and down.backlog == 250
    again = Siem()
    bg, _ = _run(tmp_path, again, 1)
    assert again.seqs == list(range(3, 254))
    assert bg.dropped == 0 and bg.backlog == 0
    local = [json.loads(ln) for ln in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert first.got + again.got == local


def test_the_cursor_holds_only_seq_and_hash(tmp_path):
    _, records = _run(tmp_path, Siem(), 2)
    assert _cursor(tmp_path) == {"seq": 1, "hash": records[-1]["hash"]}
    if os.name == "posix":
        assert (tmp_path / "audit.jsonl.f.cursor").stat().st_mode & 0o777 == 0o600


def test_the_queue_stays_small_and_the_file_fills_the_gap(tmp_path, caplog):
    target = Siem(up=False)
    bg, log = _feed(tmp_path, target)
    for i in range(500):
        log.log("e", n=i)
    assert len(bg._pending) <= 101  # the queue and the record being sent
    assert bg.backlog == 500 and bg.dropped == 0
    target.up = True
    assert bg.drain(20)
    assert target.seqs == list(range(500)) and bg.dropped == 0
    for i in range(300):  # behind again: from where it last read, not from the start
        log.log("e", n=i)
    assert bg.drain(20)
    assert target.seqs == list(range(800))
    bg.close()
    assert "does not verify" not in caplog.text
    assert verify_file(tmp_path / "audit.jsonl", keys=KEY).ok


def test_an_outage_from_the_first_record_on_survives_a_crash(tmp_path):
    bg, log = _feed(tmp_path, Siem(up=False))
    for i in range(5):
        log.log("e", n=i)
    deadline = time.monotonic() + 10
    while not (tmp_path / "audit.jsonl.f.cursor").exists() and time.monotonic() < deadline:
        time.sleep(0.01)
    # No close(): the process is gone. Without a cursor the next one would start at its own head.
    again = Siem()
    _run(tmp_path, again, 1)
    assert again.seqs == list(range(6))
    bg.close(0.1)


def test_the_cursor_is_written_at_most_once_a_second(tmp_path, monkeypatch):
    writes = []
    real = _files.write_atomic
    monkeypatch.setattr(_files, "write_atomic", lambda *a: writes.append(a) or real(*a))
    start = time.monotonic()
    bg, log = _feed(tmp_path, Siem())
    for i in range(50):
        log.log("e", n=i)
        bg.drain(5)
    assert len(writes) <= 2 + (time.monotonic() - start)
    deadline = time.monotonic() + 10
    seq = None
    while seq != 49 and time.monotonic() < deadline:
        with contextlib.suppress(PermissionError):  # Windows, in the instant it is replaced
            seq = _cursor(tmp_path)["seq"]
        time.sleep(0.05)
    assert seq == 49  # an idle feed writes it too, before any close
    bg.close()


def test_a_reader_of_the_cursor_does_not_fail_its_write(tmp_path):
    """Windows refuses to replace a file that a backup or a virus scanner has open."""
    path = tmp_path / "x.cursor"
    path.write_text("old")
    with path.open() as reader:
        threading.Timer(0.05, reader.close).start()
        _files.write_atomic(path, "new", _files.PRIVATE)
    assert path.read_text() == "new" and list(tmp_path.iterdir()) == [path]


def test_a_burst_before_the_worker_runs_loses_no_record(tmp_path):
    """The queue drops its oldest before the worker saw one: the feed starts at the first."""
    target = Siem()
    bg, log = _feed(tmp_path, target, max_backlog=2)
    with bg._cond:  # the worker cannot take a record yet
        for i in range(6):
            log.log("e", n=i)
        assert bg.backlog == 6
    assert bg.drain(10)
    bg.close()
    assert target.seqs == list(range(6)) and bg.dropped == 0


def test_a_new_feed_on_an_old_log_starts_now_and_says_so(tmp_path, caplog):
    log = AuditLogger(FileSink(tmp_path / "audit.jsonl"), chain_key=KEY, anchoring=None)
    for i in range(4):
        log.log("e", n=i)
    target = Siem()
    _run(tmp_path, target, 2)
    assert target.seqs == [4, 5]
    assert "has no cursor yet: it starts at audit record 4" in caplog.text


@pytest.mark.parametrize(
    "content", ["", "{", "[]", '{"seq": "1", "hash": "x"}', '{"seq": 1}', '{"seq":1,"hash":"no"}']
)
def test_a_bad_cursor_sends_again_rather_than_leave_a_gap(tmp_path, caplog, content):
    _run(tmp_path, Siem(), 3)
    (tmp_path / "audit.jsonl.f.cursor").write_text(content)
    target = Siem()
    bg, _ = _run(tmp_path, target, 1)
    assert target.seqs == [0, 1, 2, 3] and bg.dropped == 0
    assert "sending again from the oldest record" in caplog.text


def test_a_new_log_in_the_same_place_is_sent_from_its_start(tmp_path):
    _run(tmp_path, Siem(), 5)
    (tmp_path / "audit.jsonl").rename(tmp_path / "old.jsonl")
    target = Siem()
    _run(tmp_path, target, 2)
    assert target.seqs == [0, 1]


def test_records_missing_from_the_file_are_counted_and_do_not_stall_the_feed(tmp_path, caplog):
    path = tmp_path / "audit.jsonl"
    _run(tmp_path, Siem(), 1)
    _run(tmp_path, Siem(up=False), 6)  # 1-6 wait
    lines = path.read_bytes().splitlines(keepends=True)
    path.write_bytes(b"".join([*lines[:2], b"not json\n", b'{"seq": true}\n', *lines[5:]]))
    target = Siem()
    bg, _ = _run(tmp_path, target, 1)
    assert target.seqs == [1, 5, 6, 7]
    assert bg.dropped == 3 and "3 records are no longer in the audit file" in caplog.text


def test_an_audit_file_that_is_gone_does_not_stall_the_feed(tmp_path):
    target = Siem(up=False)
    bg, log = _feed(tmp_path, target, max_backlog=2)
    for i in range(10):
        log.log("e", n=i)
    deadline = time.monotonic() + 10
    while (tmp_path / "audit.jsonl").exists() and time.monotonic() < deadline:
        with contextlib.suppress(PermissionError):  # Windows, in the instant the feed reads it
            (tmp_path / "audit.jsonl").unlink()
    target.up = True
    assert bg.drain(10)
    bg.close()
    assert target.seqs[-2:] == [8, 9] and bg.dropped + len(target.got) == 10


@pytest.mark.parametrize(("relink", "key"), [(False, True), (True, True), (True, False)])
def test_a_record_edited_on_disk_during_an_outage_is_reported(tmp_path, caplog, relink, key):
    """The queue in memory could not be edited; what is read back from the file can."""
    path = tmp_path / "audit.jsonl"
    _run(tmp_path, Siem(), 1)
    _run(tmp_path, Siem(up=False), 3)
    _edit(path, 2, relink, data={"n": "nothing to see"})
    target = Siem()
    bg, log = _feed(tmp_path, target)
    if not key:  # the chain's links are checked without one
        bg.hmac_key = None
    log.log("e")
    assert bg.drain(10)
    bg.close()
    assert target.seqs == [1, 2, 3, 4]
    found = 2 if key else 3
    assert f"audit record {found}, read back from the audit file, does not verify" in caplog.text


def test_an_edit_of_the_last_record_read_back_is_reported(tmp_path, caplog):
    """The queue in memory follows it, so the link between the two is checked as well."""
    target = Siem(up=False)
    bg, log = _feed(tmp_path, target, max_backlog=2)
    bg.hmac_key = None
    log.log("e", n=0)
    deadline = time.monotonic() + 10
    while bg._inflight is None and time.monotonic() < deadline:
        time.sleep(0.01)  # until the worker holds record 0, so it reads the file after the edit
    assert bg._inflight
    for i in range(1, 6):
        log.log("e", n=i)
    queued = bg._pending[-2]["seq"]
    _edit(tmp_path / "audit.jsonl", queued - 1, relink=True)
    target.up = True
    assert bg.drain(10)
    bg.close()
    assert target.seqs == list(range(6))
    assert caplog.text.count("does not verify") == 1
    assert f"audit record {queued - 1}, read back" in caplog.text


def test_a_key_rotation_during_an_outage_is_not_an_edit(tmp_path, caplog):
    path = tmp_path / "audit.jsonl"
    _run(tmp_path, Siem(), 1)
    bg, log = _feed(tmp_path, Siem(up=False))
    log.log("e")
    log.log("e")
    log.rotate_key(bytes(32))
    log.log("e")
    log.log("e")
    bg.close(0.1)
    bg._thread.join(30)
    _edit(path, 4, data={"n": "nothing to see"})
    target = Siem()
    bg = BackgroundSink(target, journal=path, cursor=tmp_path / "audit.jsonl.f.cursor")
    log = AuditLogger(TeeSink(FileSink(path), bg), chain_key=bytes(32), anchoring=None)
    bg.hmac_key = lambda: log._head.secret
    log.log("e")
    assert bg.drain(10)
    bg.close()
    assert target.seqs == [1, 2, 3, 4, 5, 6]
    assert "2 records from 1 on were written under another key" in caplog.text
    assert caplog.text.count("does not verify") == 1  # a real edit beside them is named
    assert "audit record 4, read back" in caplog.text


@pytest.mark.parametrize("ts", ["0001-01-01T00:00:00", "9999-12-31T23:59:59"])
def test_a_timestamp_the_platform_cannot_convert_does_not_stall_a_feed(ts):
    record = AuditLogger(MemorySink(), chain_key=None).log("e")
    assert format_cef({**record, "ts": ts}).startswith("CEF:0|")
    assert to_ocsf({**record, "ts": ts})["unmapped"]


def test_a_record_that_cannot_be_rendered_is_refused_not_retried(monkeypatch):
    def broken(record):
        raise OverflowError("date value out of range")

    monkeypatch.setattr(siem, "format_cef", broken)
    with pytest.raises(siem.RecordRejected, match="OverflowError"):
        siem._render({}, "cef")


def test_a_forged_line_with_a_huge_seq_hides_no_record(tmp_path):
    path = tmp_path / "audit.jsonl"
    _run(tmp_path, Siem(), 1)
    _run(tmp_path, Siem(up=False), 5)
    lines = path.read_bytes().splitlines(keepends=True)
    path.write_bytes(b"".join([*lines[:2], b'{"seq":999999}\n', *lines[2:]]))
    target = Siem()
    bg, _ = _run(tmp_path, target, 1)
    assert target.seqs == [1, 2, 3, 4, 5, 6] and bg.dropped == 0


def test_a_file_that_cannot_be_read_is_tried_again(tmp_path, monkeypatch):
    _run(tmp_path, Siem(), 1)
    _run(tmp_path, Siem(up=False), 3)
    real, fails = siem._FileJournal.after, [OSError("io"), OSError("io")]

    def flaky(self, seq, before):
        if fails:
            raise fails.pop()
        return real(self, seq, before)

    monkeypatch.setattr(siem._FileJournal, "after", flaky)
    target = Siem()
    bg, _ = _run(tmp_path, target, 1)
    assert target.seqs == [1, 2, 3, 4] and bg.dropped == 0 and not fails


def test_an_unwritable_cursor_is_logged_once_and_does_not_stop_the_feed(
    tmp_path, monkeypatch, caplog
):
    def refuse(*args):
        raise OSError("read-only")

    monkeypatch.setattr(siem, "CURSOR_S", 0.0)
    monkeypatch.setattr(_files, "write_atomic", refuse)
    target = Siem()
    _run(tmp_path, target, 5)
    assert target.seqs == list(range(5))
    assert caplog.text.count("cannot write the cursor") == 1


def test_no_cursor_on_disk_is_not_called_safe(tmp_path, monkeypatch, caplog):
    """The next start cannot send what it cannot know about."""

    def refuse(*args):
        raise OSError("read-only")

    monkeypatch.setattr(_files, "write_atomic", refuse)
    _run(tmp_path, Siem(up=False), 3)
    assert "with no cursor on disk, a restart skips the records that wait" in caplog.text
    assert "the next start sends them" not in caplog.text


def test_a_record_the_collector_refuses_is_dropped_once(tmp_path):
    class Picky(Siem):
        def write(self, record):
            if record["seq"] == 1:
                raise siem.RecordRejected("400")
            super().write(record)

    bg, _ = _run(tmp_path, Picky(), 3)
    assert bg.dropped == 1 and _cursor(tmp_path)["seq"] == 2
    again = Siem()
    _run(tmp_path, again, 1)
    assert again.seqs == [3]


# ------------------------------------------------------------------------- feeds and rotation

MAX = 65536
BIG = {"text": "a " * 1500}  # about 20 records in a file of MAX bytes


@pytest.fixture
def rotating(monkeypatch):
    """Windows refuses a rename while the feed has the file open: try again at each record."""
    monkeypatch.setattr(audit, "ROTATE_RETRY_S", 0.0)


def _closed(tmp_path):
    """The closed segments, oldest first, by the seq of their last record."""
    return {int(p.name[-12:]): p for p in sorted(tmp_path.glob("audit.jsonl.seg-*"))}


def _rotate(tmp_path, log, most=40):
    """Log until a segment is closed, but at most ``most`` records."""
    before = len(_closed(tmp_path))
    for _ in range(most):
        log.log("e", **BIG)
        if len(_closed(tmp_path)) > before:
            break


def _hold_first_record(bg, log):
    """Until the target is up, the feed waits with record 0 and has read nothing back."""
    log.log("e")
    deadline = time.monotonic() + 10
    while bg._inflight is None and time.monotonic() < deadline:
        time.sleep(0.01)
    assert bg._inflight


def test_an_outage_across_rotations_loses_no_record(tmp_path, rotating):
    target = Siem(up=False)
    bg, log = _feed(tmp_path, target, max_bytes=MAX)
    _hold_first_record(bg, log)
    for _ in range(149):
        log.log("e", **BIG)
    assert len(_closed(tmp_path)) >= 5 and bg.backlog == 150
    target.up = True
    for _ in range(60):  # and it goes on rotating while the feed catches up
        log.log("e", **BIG)
    assert bg.drain(20)
    bg.close()
    assert target.seqs == list(range(210)) and bg.dropped == 0
    assert verify_file(tmp_path / "audit.jsonl", keys=KEY).records_checked == 210


def test_a_restart_with_the_cursor_in_a_closed_segment_loses_no_record(tmp_path, rotating):
    _run(tmp_path, Siem(), 30, data=BIG, max_bytes=MAX)
    _run(tmp_path, Siem(up=False), 120, data=BIG, max_bytes=MAX)
    first, second = list(_closed(tmp_path))[:2]
    assert first < _cursor(tmp_path)["seq"] == 29 < second
    again = Siem()
    bg, _ = _run(tmp_path, again, 1, max_bytes=MAX)
    assert again.seqs == list(range(30, 151)) and bg.dropped == 0


def test_segments_that_end_before_the_cursor_are_not_read(tmp_path, rotating):
    """After a restart they can be gigabytes."""
    _run(tmp_path, Siem(), 100, data=BIG, max_bytes=MAX)
    first, second = list(_closed(tmp_path))[:2]
    journal = siem._FileJournal(tmp_path / "audit.jsonl")
    with contextlib.closing(journal._records(seq=first + 1)) as records:
        assert next(records)[0]["seq"] == first + 1
    # Unless the names are wrong: a record is not given up before the whole log was read.
    _closed(tmp_path)[second].rename(tmp_path / "audit.jsonl.seg-000000000000")
    assert journal.after(first, second + 1)[0]["seq"] == first + 1


def test_rotations_while_the_feed_reads_a_segment_hide_no_record(tmp_path, rotating):
    """The active file at the time of the listing is closed before the feed gets to it."""
    path = tmp_path / "audit.jsonl"
    log = AuditLogger(FileSink(path, max_bytes=MAX), chain_key=KEY, anchoring=None)
    for _ in range(70):
        log.log("e", **BIG)
    before = len(_closed(tmp_path))
    with contextlib.closing(siem._FileJournal(path)._records()) as records:
        first, *_ = next(records)
        _rotate(tmp_path, log)
        _rotate(tmp_path, log)
        read = [first["seq"], *(r["seq"] for r, *_ in records)]
    assert len(_closed(tmp_path)) == before + 2
    assert read == list(range(log.checkpoint()["seq"] + 1))


@pytest.mark.parametrize("when", ["before the open", "before the listing", "after the listing"])
def test_a_rotation_as_the_feed_opens_the_log_loses_no_record(
    tmp_path, monkeypatch, rotating, when
):
    """All it still has to send is in the file that is closed under it."""
    target, rotated = Siem(up=False), []
    bg, log = _feed(tmp_path, target, max_bytes=MAX, max_backlog=2)
    _hold_first_record(bg, log)
    for _ in range(9):
        log.log("e", **BIG)
    assert not _closed(tmp_path)
    name = "_open_active" if when == "before the open" else "_older_segments"
    real = getattr(siem, name)

    def rotate():
        if not rotated:
            rotated.append(True)
            _rotate(tmp_path, log, 15)  # more would be refused on Windows while it is open
            rotated[:] = [len(_closed(tmp_path))]

    def hooked(*args):
        if when != "after the listing":
            rotate()
        found = real(*args)
        rotate()
        return found

    monkeypatch.setattr(siem, name, hooked)
    target.up = True
    assert bg.drain(20)
    bg.close()
    # Windows refuses the other two: the feed has the file open.
    assert rotated == [1] or (os.name == "nt" and when != "before the open")
    assert target.seqs == list(range(len(target.got))) and len(target.got) > 10
    assert bg.dropped == 0


def test_a_feed_waits_for_the_file_a_rotation_has_yet_to_make(
    tmp_path, monkeypatch, caplog, rotating
):
    """Between the rename and the create (a full disk can make that long) nothing is lost."""
    target, renamed, go = Siem(up=False), threading.Event(), threading.Event()
    bg, log = _feed(tmp_path, target, max_bytes=MAX, max_backlog=2)
    _hold_first_record(bg, log)
    real = FileSink._create

    def create(self):
        if self._space.to_create is not None:
            renamed.set()
            go.wait(30)
        real(self)

    monkeypatch.setattr(FileSink, "_create", create)
    writer = threading.Thread(target=lambda: [log.log("e", **BIG) for _ in range(29)])
    writer.start()
    try:
        assert renamed.wait(10) and not (tmp_path / "audit.jsonl").exists()
        target.up = True
        deadline = time.monotonic() + 10
        while "cannot read back" not in caplog.text and time.monotonic() < deadline:
            time.sleep(0.01)
        assert "cannot read back" in caplog.text and bg.dropped == 0
    finally:
        go.set()
        writer.join(10)
    assert bg.drain(20)
    bg.close()
    assert target.seqs == list(range(30)) and bg.dropped == 0


def test_the_empty_name_a_rotation_takes_first_is_no_segment(tmp_path, rotating):
    """POSIX: the logger makes it just before the rename, and a crash there leaves it."""
    _run(tmp_path, Siem(up=False), 50, data=BIG, max_bytes=MAX)
    (tmp_path / "audit.jsonl.seg-000000000049").touch()
    (tmp_path / "audit.jsonl.f.cursor").write_text("no cursor")  # so it looks for the oldest too
    target = Siem()
    bg, _ = _run(tmp_path, target, 1)
    assert target.seqs == list(range(51)) and bg.dropped == 0


def test_a_segment_archived_after_its_delivery_is_not_missed(tmp_path, caplog, rotating):
    _run(tmp_path, Siem(), 70, data=BIG, max_bytes=MAX)
    *old, _ = _closed(tmp_path).values()
    assert len(old) >= 2
    for segment in old:
        segment.unlink()
    target = Siem()
    bg, _ = _run(tmp_path, target, 40, data=BIG, max_bytes=MAX)
    assert target.seqs == list(range(70, 110)) and bg.dropped == 0
    # The one the cursor is in, too, once it is at its end.
    last = list(_closed(tmp_path))[-1]
    end = json.loads(_closed(tmp_path)[last].read_text().splitlines()[-1])
    (tmp_path / "audit.jsonl.f.cursor").write_text(json.dumps({"seq": last, "hash": end["hash"]}))
    for segment in _closed(tmp_path).values():
        segment.unlink()
    target = Siem()
    bg, _ = _run(tmp_path, target, 1)
    assert target.seqs == list(range(last + 1, 111)) and bg.dropped == 0
    assert "no longer in the audit file" not in caplog.text
    assert "sending again" not in caplog.text and "does not verify" not in caplog.text


def test_a_segment_archived_before_its_delivery_is_counted_exactly(tmp_path, caplog, rotating):
    _run(tmp_path, Siem(), 5, data=BIG, max_bytes=MAX)
    _run(tmp_path, Siem(up=False), 100, data=BIG, max_bytes=MAX)
    last, segment = next(iter(_closed(tmp_path).items()))
    segment.unlink()
    target = Siem()
    bg, _ = _run(tmp_path, target, 1)
    assert target.seqs == list(range(last + 1, 106)) and bg.dropped == last - 4 > 0
    assert f"{last - 4} records are no longer in the audit file" in caplog.text


def test_at_the_total_limit_the_anchor_is_retried_and_its_record_is_written_later(tmp_path):
    """And that record is not tried again, with a traceback, at every probe."""
    limits = f"audit: {{file: audit.jsonl, max_bytes: {MAX}, max_total_bytes: {3 * MAX}}}\n"
    config = write_config(tmp_path, extra=limits)
    app = Gateway(config, transport=FakeUpstream(), allow_unprotected_header_identity=True)
    now, store = [0.0], Store(up=False)
    app._audit.anchoring = Anchoring([store], every=10**6, interval_s=300, monotonic=lambda: now[0])
    for data in (BIG, {}):
        with pytest.raises(OSError, match="total limit"):
            for _ in range(1000):
                app._audit.log("e", **data)

    def refused():
        text = admin(app, "/metrics")[1]
        return metric(text, "agentsec_gateway_audit_write_failures_total")

    def records():
        files = [*_closed(tmp_path).values(), tmp_path / "audit.jsonl"]
        found = [json.loads(line) for f in files for line in f.read_text().splitlines()]
        return [r["data"] for r in found if r["event"] == "audit_anchor_failed"]

    before = refused()
    now[0] = 301.0
    for _ in range(5):
        _poll(app)
    assert store.tries == 1 and refused() == before + 1
    now[0] = 362.0
    for _ in range(5):
        _poll(app)
    assert store.tries == 2 and refused() == before + 2
    store.up, now[0] = True, 423.0
    _poll(app)
    assert store.got == [app._audit.checkpoint()["seq"]] and not records()
    next(iter(_closed(tmp_path).values())).unlink()  # archived: there is room again
    now[0] = 484.0
    for _ in range(3):
        _poll(app)
    assert records() == [{"anchors": [], "errors": [], "failures": 2}]


def test_reading_back_follows_a_log_that_was_split(tmp_path):
    """What rotation needs of the reader: a place found in a file that was then renamed."""
    path, closed = tmp_path / "audit.jsonl", tmp_path / "audit.jsonl.seg-000000000005"
    log = AuditLogger(FileSink(path), chain_key=KEY, anchoring=None)
    for i in range(6):
        log.log("e", n=i)
    journal = siem._FileJournal(path)
    assert [r["seq"] for r in journal.after(1, 4)] == [2, 3]
    path.rename(closed)
    for i in range(3):
        log.log("e", n=i)
    assert [r["seq"] for r in journal.after(3, 9)] == [4, 5, 6, 7, 8]
    assert [r["seq"] for r in journal.after(7, 9)] == [8]


def test_journal_and_cursor_go_together(tmp_path):
    with pytest.raises(ValueError, match="together"):
        BackgroundSink(Siem(), journal=tmp_path / "a")


def test_a_record_in_a_journaled_feed_is_queued_without_reading_anything(tmp_path, monkeypatch):
    """The request path: no file is read or written for the feed, whatever its state."""
    stuck = threading.Event()

    class Stuck:
        def write(self, record):
            stuck.wait(30)

    bg, log = _feed(tmp_path, Stuck())
    record = log.log("e")
    start = time.monotonic()
    for i in range(1000):
        bg.write({**record, "seq": record["seq"] + i + 1})
    assert time.monotonic() - start < 0.5 * BUDGET_SCALE  # the sink is stuck 30 s
    stuck.set()
    bg.close(0.1)


# ------------------------------------------------------------------------- cef_file, RetrySink


def test_a_full_disk_does_not_write_cef_lines_twice(tmp_path, monkeypatch):
    out = tmp_path / "audit.cef"
    sink = CefFileSink(out)
    records = [
        AuditLogger(MemorySink(), chain_key=None, session_id=str(i)).log("e") for i in range(3)
    ]
    sink.write(records[0])
    whole = out.read_bytes()
    real = os.write

    def full(fd, data):
        real(fd, bytes(data[:20]))  # part of it fits
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(os, "write", full)
    for _ in range(3):
        with pytest.raises(OSError, match="No space"):
            sink.write(records[1])
        assert out.read_bytes() == whole
    monkeypatch.setattr(os, "write", real)
    sink.write(records[1])
    sink.write(records[2])
    lines = out.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3 and all(ln.startswith("CEF:0|") for ln in lines)


def test_the_gateway_resumes_its_feeds_from_the_audit_file(tmp_path):
    cef = tmp_path / "x.cef"
    config = dataclasses.replace(write_config(tmp_path), cef_file=str(cef))

    def start():
        return Gateway(config, transport=FakeUpstream(), allow_unprotected_header_identity=True)

    app = start()
    (feed,) = app.metrics.delivery
    assert feed.drain(10)
    good, feed._sink = feed._sink, Siem(up=False)
    feed._wait = lambda s: time.sleep(0.01)
    assert call(app, body=chat())[0] == 200
    assert good is not feed._sink and feed.backlog
    app.close(0.2)
    feed._thread.join(30)
    app = start()
    assert app.metrics.delivery[0].drain(10)
    app.close(1)
    local = (tmp_path / "audit.jsonl").read_text().splitlines()
    lines = cef.read_text(encoding="utf-8").splitlines()
    assert len(lines) == len(local)
    for line, record in zip(lines, map(json.loads, local), strict=True):
        assert record["hash"] in line


def test_no_feed_url_in_a_cursor_name_and_a_cursor_for_each_feed(tmp_path, caplog):
    url = "https://127.0.0.1:9/collect?token=hunter2"
    entry = f"    - url: {url}\n      format: json\n      timeout_s: 0.2\n"
    config = write_config(tmp_path, "audit:\n  file: audit.jsonl\n  siem:\n" + entry * 2)
    app = Gateway(config, transport=FakeUpstream(), allow_unprotected_header_identity=True)
    names = [str(f._cursor) for f in app.metrics.delivery]
    app.close(0.2)
    assert len(set(names)) == 2
    assert not any("hunter2" in n or "collect" in n for n in names)
    assert "hunter2" not in caplog.text


def _cef_gateway(tmp_path):
    config = dataclasses.replace(write_config(tmp_path), cef_file=str(tmp_path / "x.cef"))
    return Gateway(config, transport=FakeUpstream(), allow_unprotected_header_identity=True)


def test_the_gateway_does_not_start_without_a_place_for_the_cursor(tmp_path, monkeypatch):
    """Without one, a restart during a SIEM outage would skip the backlog."""
    real = _files.write_atomic

    def refuse(path, *args):
        if str(path).endswith(".cursor"):
            raise PermissionError(13, "Permission denied")
        real(path, *args)

    monkeypatch.setattr(_files, "write_atomic", refuse)
    with pytest.raises(ConfigError, match="cursor"):
        _cef_gateway(tmp_path)


def test_the_cursor_is_there_before_the_first_record(tmp_path, monkeypatch, caplog):
    """The start writes it, not the worker, which a crash can come before."""
    monkeypatch.setattr(BackgroundSink, "_run", lambda self: None)  # a worker that never ran
    (feed,) = _cef_gateway(tmp_path).metrics.delivery
    assert json.loads(feed._cursor.read_text())["seq"] == -1
    assert "no cursor yet" not in caplog.text
    feed._cursor.unlink()
    last = json.loads((tmp_path / "audit.jsonl").read_text().splitlines()[-1])
    (feed,) = _cef_gateway(tmp_path).metrics.delivery  # a new feed on an old log
    at = {"seq": last["seq"], "hash": last["hash"]}
    assert json.loads(feed._cursor.read_text()) == at
    assert f"no cursor yet: it starts at audit record {last['seq'] + 1}" in caplog.text
    (feed,) = _cef_gateway(tmp_path).metrics.delivery
    assert json.loads(feed._cursor.read_text()) == at  # one that is there stays as it is


def test_the_gateway_checks_what_it_reads_back_with_the_chain_key(tmp_path, caplog):
    app = _cef_gateway(tmp_path)
    (feed,) = app.metrics.delivery
    assert feed.drain(10)
    feed._sink, feed._wait = Siem(up=False), lambda s: time.sleep(0.01)
    for _ in range(2):
        assert call(app, body=chat())[0] == 200
    app.close(0.2)
    feed._thread.join(30)
    path = tmp_path / "audit.jsonl"
    waiting = json.loads(feed._cursor.read_text())["seq"] + 1
    assert waiting < len(path.read_text().splitlines()) - 1  # the start checks the last itself
    _edit(path, waiting, actor="nobody")
    app = _cef_gateway(tmp_path)
    assert app.metrics.delivery[0].drain(10)
    app.close(1)
    assert f"audit record {waiting}, read back from the audit file, does not verify" in caplog.text


def test_a_cef_line_cut_short_by_a_crash_does_not_take_the_next_one(tmp_path):
    out = tmp_path / "audit.cef"
    record = AuditLogger(MemorySink(), chain_key=None).log("e")

    def write():
        sink = CefFileSink(out)
        sink.write(record)
        sink.close()

    write()
    whole = out.read_bytes()
    out.write_bytes(whole + whole[:20])
    write()
    lines = out.read_bytes().splitlines(keepends=True)
    assert len(lines) == 3 and lines[0] == lines[2] == whole
    CefFileSink(out).close()
    assert out.read_bytes() == b"".join(lines)  # a whole file is left as it is


def test_retry_sink_is_bounded():
    down = Siem(up=False)
    sink = RetrySink(down, max_backlog=3)
    for i in range(5):
        sink.write({"seq": i})
    assert sink.backlog == 3 and sink.dropped == 2
    down.up = True
    sink.flush()
    assert down.seqs == [2, 3, 4] and sink.backlog == 0
