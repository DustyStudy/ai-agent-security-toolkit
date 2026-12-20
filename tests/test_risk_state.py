"""RiskWindow on a shared StateStore: replicas count into one window, a restart keeps it."""

from __future__ import annotations

from pathlib import Path

from agentsec.middleware.audit import AuditLogger, MemorySink
from agentsec.middleware.risk import ALERT, COMPOSITION, RiskWindow
from agentsec.state.sqlite import SqliteStore


class Clock:
    def __init__(self) -> None:
        self.now = 1_000_000.0

    def __call__(self) -> float:
        return self.now


def flagged(sink: MemorySink, risk: RiskWindow, request: str, actor: str = "alice") -> None:
    log = AuditLogger(sink).bind(actor=actor, session_id=request)
    log.observer = risk.observe
    log.log("injection_signal", source="user", score=0.9, signals=["x"], blocked=True)


def alerts(sink: MemorySink, event: str = ALERT) -> list[dict]:
    return [r for r in sink.records if r["event"] == event]


def store(tmp_path: Path, clock: Clock) -> SqliteStore:
    return SqliteStore(tmp_path / "risk.db", "risk", clock=clock)


def test_two_replicas_count_into_one_window_and_alert_once(tmp_path: Path) -> None:
    clock, sink = Clock(), MemorySink()
    a = RiskWindow(3, 60, action="block", clock=clock, store=store(tmp_path, clock))
    b = RiskWindow(3, 60, action="block", clock=clock, store=store(tmp_path, clock))
    flagged(sink, a, "r1")
    flagged(sink, b, "r2")
    flagged(sink, b, "r2")  # the same request again: not a second count
    assert not a.blocked("alice") and not alerts(sink)
    flagged(sink, a, "r2")  # seen by the other replica already
    assert not a.blocked("alice")
    flagged(sink, a, "r3")
    flagged(sink, b, "r4")
    assert a.blocked("alice") and b.blocked("alice") and not a.blocked("bob")
    assert len(alerts(sink)) == 1


def test_a_restart_keeps_the_window_and_it_still_drains(tmp_path: Path) -> None:
    clock, sink = Clock(), MemorySink()
    first = RiskWindow(2, 60, action="block", clock=clock, store=store(tmp_path, clock))
    flagged(sink, first, "r1")
    flagged(sink, first, "r2")
    assert first.blocked("alice")
    restarted = RiskWindow(2, 60, action="block", clock=clock, store=store(tmp_path, clock))
    assert restarted.blocked("alice")
    clock.now += 61
    assert not restarted.blocked("alice")


def test_novel_is_shared_across_replicas(tmp_path: Path) -> None:
    clock = Clock()
    a = RiskWindow(3, 600, clock=clock, store=store(tmp_path, clock))
    b = RiskWindow(3, 600, clock=clock, store=store(tmp_path, clock))
    msg = {"role": "user", "content": "hello"}
    assert a.novel("alice", [msg]) == [True]
    assert b.novel("alice", [msg, {"role": "user", "content": "new"}]) == [False, True]
    assert b.novel("bob", [msg]) == [True]
    assert a.novel("alice", [{"role": "assistant", "content": "x"}]) == [False]
    clock.now += 601  # history leaves with the window: it counts again
    assert a.novel("alice", [msg]) == [True]


def test_composition_split_across_replicas_alerts_once(tmp_path: Path) -> None:
    clock, sink = Clock(), MemorySink()
    a = RiskWindow(10, 3600, clock=clock, store=store(tmp_path, clock))
    b = RiskWindow(10, 3600, clock=clock, store=store(tmp_path, clock))
    log = AuditLogger(sink).bind(actor="alice", session_id="s")
    a.observe_texts(log, ["OpenProcess on the game"])
    b.observe_texts(log, ["VirtualAllocEx in a remote process"])
    assert not alerts(sink, COMPOSITION)
    a.observe_texts(log, ["CreateRemoteThread helper"])
    b.observe_texts(log, ["WriteProcessMemory too"])
    hits = alerts(sink, COMPOSITION)
    assert [h["data"]["template"] for h in hits] == ["process_injection"]
    assert set(hits[0]["data"]["groups"]) >= {"allocate", "execute", "open"}


def test_actor_names_are_not_stored_in_clear(tmp_path: Path) -> None:
    clock = Clock()
    s = store(tmp_path, clock)
    flagged(MemorySink(), RiskWindow(2, 60, clock=clock, store=s), "r1", actor="alice@corp")
    s.close()
    assert b"alice@corp" not in (tmp_path / "risk.db").read_bytes()
