"""agentsec.state: the StateStore contract, run against the memory backend.

Lane B's sqlite and redis backends parametrize the ``store`` fixture to run these too.
"""

from __future__ import annotations

import threading

import pytest

from agentsec.state import StateError, StateStore, default_url, open_store
from agentsec.state.memory import MemoryStore


class _Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


@pytest.fixture
def store() -> StateStore:
    return open_store("memory://", "test")


def test_open_store_returns_a_state_store(store: StateStore) -> None:
    assert isinstance(store, StateStore)


def test_get_set_delete(store: StateStore) -> None:
    assert store.get("k") is None
    store.set("k", b"v")
    assert store.get("k") == b"v"
    store.delete("k")
    store.delete("k")  # deleting a missing key is fine
    assert store.get("k") is None


def test_set_if_absent_once(store: StateStore) -> None:
    assert store.set_if_absent("jti", b"1")
    assert not store.set_if_absent("jti", b"2")
    assert store.get("jti") == b"1"


def test_incr_counts_from_zero(store: StateStore) -> None:
    assert store.incr("n") == 1
    assert store.incr("n", 5) == 6
    assert store.get("n") == b"6"
    store.set("s", b"text")
    with pytest.raises(StateError):
        store.incr("s")


def test_ttl_expiry_on_a_monotonic_clock() -> None:
    clock = _Clock()
    s = MemoryStore("t", clock=clock)
    s.set("k", b"v", ttl=10)
    assert s.set_if_absent("j", b"1", ttl=5) and not s.set_if_absent("j", b"2", ttl=5)
    assert s.incr("q", ttl=10) == 1
    clock.t += 6
    assert s.set_if_absent("j", b"3", ttl=5)  # the first one expired
    assert s.incr("q", ttl=100) == 2  # an existing key keeps its window
    clock.t += 5
    assert s.get("k") is None and s.get("q") is None
    with pytest.raises(ValueError):
        s.set("k", b"v", ttl=0)


def test_set_if_absent_and_incr_are_atomic_across_threads(store: StateStore) -> None:
    wins: list[bool] = []
    barrier = threading.Barrier(16)

    def race() -> None:
        barrier.wait()
        wins.append(store.set_if_absent("once", b"x"))
        for _ in range(100):
            store.incr("count")

    threads = [threading.Thread(target=race) for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert wins.count(True) == 1
    assert store.get("count") == b"1600"


def test_namespaces_and_stores_do_not_share_keys() -> None:
    a, b = open_store("memory://", "a"), open_store("memory://", "b")
    a.set("k", b"1")
    assert b.get("k") is None


def test_closed_store_refuses(store: StateStore) -> None:
    store.close()
    with pytest.raises(StateError):
        store.get("k")


@pytest.mark.parametrize("url", ["", "memory", "ftp://x", "memory://host/path", "postgres://db"])
def test_bad_urls_are_refused(url: str) -> None:
    with pytest.raises(StateError):
        open_store(url, "ns")


def test_bad_namespace_is_refused() -> None:
    with pytest.raises(StateError, match="namespace"):
        open_store("memory://", "a:b")


def test_default_url_reads_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AGENTSEC_STATE_URL", raising=False)
    assert default_url() == "memory://"
    monkeypatch.setenv("AGENTSEC_STATE_URL", "redis://cache:6379/0")
    assert default_url() == "redis://cache:6379/0"
