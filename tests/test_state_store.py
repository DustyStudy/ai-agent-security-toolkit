"""agentsec.state: the StateStore contract, run against every backend.

Redis tests run when ``AGENTSEC_TEST_REDIS_URL`` names a server (or one answers on
localhost:6379, db 15) and skip otherwise; with ``AGENTSEC_REQUIRE_REDIS=1`` (set in CI) a
missing server fails them instead.
"""

from __future__ import annotations

import multiprocessing
import os
import sys
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from agentsec.state import StateError, StateStore, default_url, open_store
from agentsec.state.memory import MemoryStore
from agentsec.state.sqlite import SqliteStore, path_of
from tests.conftest import REDIS_TEST_TIMEOUT_S

MakeStore = Callable[..., StateStore]


class _Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


def redis_url() -> str | None:
    """A Redis server for tests, or None (then redis tests skip, or fail when required)."""
    named = os.environ.get("AGENTSEC_TEST_REDIS_URL")
    url = named or "redis://localhost:6379/15"
    wait = REDIS_TEST_TIMEOUT_S if named else 0.5  # a guessed server is only probed briefly
    try:
        import redis

        redis.Redis.from_url(url, socket_timeout=wait, socket_connect_timeout=wait).ping()
    except Exception as exc:  # noqa: BLE001 - no server or no redis-py: skip
        if os.environ.get("AGENTSEC_REQUIRE_REDIS") == "1":
            pytest.fail(f"AGENTSEC_REQUIRE_REDIS=1 but no redis server answered: {exc!r}")
        return None
    return url


def backend_url(backend: str, tmp_path: Path) -> str:
    if backend == "memory":
        return "memory://"
    if backend == "sqlite":
        return f"sqlite:///{(tmp_path / 'state.db').as_posix()}"
    found = redis_url()
    if found is None:
        pytest.skip("no redis server (set AGENTSEC_TEST_REDIS_URL)")
    return found


def _maker(url: str) -> Iterator[MakeStore]:
    run = uuid.uuid4().hex[:12]  # keeps redis runs apart
    opened: list[StateStore] = []

    def make(namespace: str = "test") -> StateStore:
        s = open_store(url, f"{namespace}-{run}")
        opened.append(s)
        return s

    yield make
    for s in opened:
        s.close()


@pytest.fixture(params=["memory", "sqlite", "redis"])
def make_store(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[MakeStore]:
    """``make_store(namespace)``: stores of one backend sharing one file or server."""
    yield from _maker(backend_url(request.param, tmp_path))


@pytest.fixture(params=["sqlite", "redis"])
def shared_url(request: pytest.FixtureRequest, tmp_path: Path) -> str:
    """A backend other processes see, with a fresh namespace suffix appended after '#'."""
    return backend_url(request.param, tmp_path) + "#" + uuid.uuid4().hex[:12]


@pytest.fixture
def store(make_store: MakeStore) -> StateStore:
    return make_store("test")


def test_open_store_returns_a_state_store(store: StateStore) -> None:
    assert isinstance(store, StateStore)


def test_get_set_delete(store: StateStore) -> None:
    assert store.get("k") is None
    store.set("k", b"v")
    assert store.get("k") == b"v"
    store.set("k", b"w")
    assert store.get("k") == b"w"
    store.delete("k")
    store.delete("k")  # deleting a missing key is fine
    assert store.get("k") is None


def test_any_bytes_and_any_key(store: StateStore) -> None:
    blob = bytes(range(256)) * 4096  # 1 MiB with NULs
    for key in ("a:b", "../x", "with space", "ключ", "x" * 300):
        store.set(key, blob)
        assert store.get(key) == blob


def test_set_if_absent_once(store: StateStore) -> None:
    assert store.set_if_absent("jti", b"1")
    assert not store.set_if_absent("jti", b"2")
    assert store.get("jti") == b"1"
    store.delete("jti")
    assert store.set_if_absent("jti", b"3")


def test_incr_counts_from_zero(store: StateStore) -> None:
    assert store.incr("n") == 1
    assert store.incr("n", 5) == 6
    assert store.incr("n", -10) == -4
    assert store.get("n") == b"-4"
    store.set("s", b"text")
    with pytest.raises(StateError):
        store.incr("s")
    assert store.get("s") == b"text"


def test_ttl_in_real_time(store: StateStore) -> None:
    ttl = 2.0  # the setup below must finish inside it, even on a loaded host
    start = time.monotonic()
    store.set("k", b"v", ttl=ttl)
    assert store.set_if_absent("j", b"1", ttl=ttl)
    assert store.incr("q", ttl=ttl) == 1
    store.set("forever", b"v")
    store.set("k2", b"v", ttl=ttl)
    store.set("k2", b"v")  # a set without ttl clears the expiry
    assert store.incr("q", ttl=100) == 2  # an existing key keeps its window
    assert time.monotonic() - start < ttl, "setup outlived the ttl, so it proved nothing"
    time.sleep(max(0.0, start + ttl + 1.0 - time.monotonic()))
    assert store.get("k") is None and store.get("q") is None
    assert store.set_if_absent("j", b"2", ttl=5)  # the first one expired
    assert store.get("forever") == b"v" and store.get("k2") == b"v"
    with pytest.raises(ValueError):
        store.set("k", b"v", ttl=0)
    with pytest.raises(ValueError):
        store.incr("k", ttl=-1)


@pytest.mark.parametrize("cls", [MemoryStore, "sqlite"])
def test_ttl_expiry_on_an_injected_clock(cls: object, tmp_path: Path) -> None:
    clock = _Clock()
    s = (
        MemoryStore("t", clock=clock)
        if cls is MemoryStore
        else SqliteStore(tmp_path / "c.db", "t", clock=clock)
    )
    s.set("k", b"v", ttl=10)
    assert s.set_if_absent("j", b"1", ttl=5) and not s.set_if_absent("j", b"2", ttl=5)
    assert s.incr("q", ttl=10) == 1
    clock.t += 6
    assert s.set_if_absent("j", b"3", ttl=5)  # the first one expired
    assert s.incr("q", ttl=100) == 2  # an existing key keeps its window
    clock.t += 5
    assert s.get("k") is None and s.get("q") is None
    assert s.incr("q") == 1  # expired: counts from zero again
    s.close()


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


def test_namespaces_and_stores_do_not_share_keys(make_store: MakeStore) -> None:
    a, b, a2 = make_store("a"), make_store("b"), make_store("a")
    a.set("k", b"1")
    assert b.get("k") is None
    if not isinstance(a, MemoryStore):  # one file or server: a second handle sees it
        assert a2.get("k") == b"1"


def test_closed_store_refuses(store: StateStore) -> None:
    store.close()
    with pytest.raises(StateError):
        store.get("k")
    store.close()  # twice is fine


def _open_shared(url: str) -> StateStore:
    from agentsec.state import redis as backend

    backend.TIMEOUT_S = REDIS_TEST_TIMEOUT_S  # a spawned child misses the conftest fixture
    url, _, ns = url.rpartition("#")
    return open_store(url, f"proc-{ns}")


def _race_worker(url: str, start: float, out: multiprocessing.Queue) -> None:  # type: ignore[type-arg]
    try:
        s = _open_shared(url)
        while time.time() < start:
            time.sleep(0.001)
        won: object = s.set_if_absent("once", b"x")
        for _ in range(100):
            s.incr("count")
        s.close()
    except BaseException as exc:  # noqa: BLE001 - the parent shows it instead of timing out
        won = repr(exc)
    out.put(won)


def test_atomic_across_processes(shared_url: str) -> None:
    ctx = multiprocessing.get_context("spawn")
    out = ctx.Queue()
    start = time.time() + 3  # spawn is slow on Windows: start together
    procs = [ctx.Process(target=_race_worker, args=(shared_url, start, out)) for _ in range(4)]
    for p in procs:
        p.start()
    wins = [out.get(timeout=60) for _ in procs]
    assert [w for w in wins if not isinstance(w, bool)] == []
    for p in procs:
        p.join(30)
        assert p.exitcode == 0
    assert wins.count(True) == 1
    s = _open_shared(shared_url)
    assert s.get("count") == b"400"
    s.close()


def _first_open_worker(folder: str, starts: list[float], out: multiprocessing.Queue) -> None:  # type: ignore[type-arg]
    errors = []
    for i, start in enumerate(starts):
        while time.time() < start:
            pass
        try:
            s = SqliteStore(Path(folder) / f"{i}.db", "race")
            s.incr("n")
            s.close()
        except BaseException as exc:  # noqa: BLE001 - reported to the parent
            errors.append(repr(exc))
    out.put(errors)


def test_replicas_opening_a_new_sqlite_file_together_all_start(tmp_path: Path) -> None:
    # Switching a new file to WAL answered "database is locked" at once to about one opener
    # in five, so replicas starting together on one fresh file failed at startup.
    ctx = multiprocessing.get_context("spawn")
    out = ctx.Queue()
    t0 = time.time() + 3  # spawn is slow on Windows
    starts = [t0 + 0.2 * i for i in range(8)]
    procs = [
        ctx.Process(target=_first_open_worker, args=(str(tmp_path), starts, out)) for _ in range(8)
    ]
    for p in procs:
        p.start()
    errors = [e for _ in procs for e in out.get(timeout=90)]
    for p in procs:
        p.join(30)
    assert errors == []
    for i in range(len(starts)):
        s = SqliteStore(tmp_path / f"{i}.db", "race")
        assert s.get("n") == b"8"
        s.close()


def _write_then_exit(url: str) -> None:
    s = _open_shared(url)
    s.set("taint", b"tool result", ttl=600)
    s.close()


def test_survives_a_restart(shared_url: str) -> None:
    ctx = multiprocessing.get_context("spawn")
    p = ctx.Process(target=_write_then_exit, args=(shared_url,))
    p.start()
    p.join(60)
    assert p.exitcode == 0
    s = _open_shared(shared_url)
    assert s.get("taint") == b"tool result"
    s.close()


def test_sqlite_file_is_private_and_wal(tmp_path: Path) -> None:
    path = tmp_path / "sub" / "s.db"
    s = open_store(f"sqlite:///{path.as_posix()}", "ns")
    s.set("k", b"v")
    import sqlite3

    db = sqlite3.connect(path)
    assert db.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    (key,) = db.execute("SELECT key FROM kv").fetchone()
    assert key == "agentsec:ns:k"
    db.close()
    if sys.platform != "win32":
        assert path.stat().st_mode & 0o077 == 0
    s.close()


def test_sqlite_purges_expired_rows(tmp_path: Path) -> None:
    clock = _Clock()
    s = SqliteStore(tmp_path / "p.db", "t", clock=clock)
    for i in range(300):
        s.set(f"k{i}", b"v", ttl=1)
    clock.t += 2
    for i in range(300):
        s.set(f"n{i}", b"v")
    import sqlite3

    db = sqlite3.connect(tmp_path / "p.db")
    assert db.execute("SELECT count(*) FROM kv WHERE key LIKE '%:k%'").fetchone()[0] < 300
    db.close()
    s.close()


def test_sqlite_writes_one_page_per_change_of_a_known_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The PDP's writes for one check: a counter, then a lease around the session's state."""
    import agentsec.state.sqlite as backend

    monkeypatch.setattr(backend, "CHECKPOINT_EVERY_S", 60)
    s = SqliteStore(tmp_path / "w.db", "t")

    def check() -> None:
        s.incr("count", ttl=60)
        assert s.set_if_absent("lease", b"me", ttl=30)
        assert s.set_fenced("state", b"x" * 300, "lease", b"me", ttl=60)
        assert s.compare_and_delete("lease", b"me") and s.get("lease") is None

    check()
    wal = Path(f"{tmp_path / 'w.db'}-wal")
    before = wal.stat().st_size
    for _ in range(100):
        check()
    # Replacing or deleting a row also rewrote its index page: twice the pages, slower tails.
    assert (wal.stat().st_size - before) / 100 / 4096 < 4.5
    s.close()


def test_sqlite_checkpoints_in_the_background_and_the_wal_stays_bounded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import agentsec.state.sqlite as backend

    monkeypatch.setattr(backend, "CHECKPOINT_EVERY_S", 0.05)
    path = tmp_path / "w.db"
    wal = Path(f"{path}-wal")
    s = SqliteStore(path, "t")
    assert s._db is not None
    # Commits checkpoint only as a backstop, which caps the WAL at about 40 MB.
    backstop = s._db.execute("PRAGMA wal_autocheckpoint").fetchone()[0]
    assert backstop == backend.WAL_BACKSTOP_PAGES
    for i in range(1500):  # about 1500 WAL pages: under the backstop, over SQLite's 1000
        s.set(f"a{i}", b"v")
    first, before = wal.stat().st_size, path.stat().st_size
    # Idle: wait for the background checkpoint to copy the WAL into the database file, which then
    # grows and settles. A fixed sleep was too short for loaded CI runners.
    deadline, last = time.monotonic() + 30, -1
    while time.monotonic() < deadline:
        size = path.stat().st_size
        if size > before and size == last:
            break
        last = size
        time.sleep(0.2)
    assert path.stat().st_size > before, "the background thread never checkpointed"
    for i in range(1500):
        s.set(f"b{i}", b"v")
    # Checkpointed, the WAL restarts from its start and is reused: it did not double.
    assert wal.stat().st_size < first * 1.5
    thread = s._checkpointer
    assert thread is not None and thread.is_alive()
    s.close()
    assert not thread.is_alive()


def test_a_dropped_sqlite_store_joins_its_checkpoint_thread(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import gc

    import agentsec.state.sqlite as backend

    real = backend._checkpoint_loop

    def slow_to_finish(path: str, stop: threading.Event) -> None:
        real(path, stop)
        time.sleep(0.5)  # still busy after the stop signal, as a thread inside SQLite can be

    monkeypatch.setattr(backend, "_checkpoint_loop", slow_to_finish)
    s = SqliteStore(tmp_path / "d.db", "t")
    thread = s._checkpointer
    assert thread is not None and thread.is_alive()
    del s
    gc.collect()
    # Joined, not just signalled: no daemon thread may be inside SQLite at interpreter exit.
    assert not thread.is_alive()
    # close() then the finalizer (at exit) is harmless: the join is on a finished thread.
    s2 = SqliteStore(tmp_path / "e.db", "t")
    s2.close()
    del s2
    gc.collect()


@pytest.mark.parametrize(
    ("url", "path"),
    [
        ("sqlite:///state.db", "state.db"),
        ("sqlite:////var/lib/agentsec/s.db", "/var/lib/agentsec/s.db"),
        ("sqlite:///C:/agentsec/s.db", "C:/agentsec/s.db"),
    ],
)
def test_sqlite_url_paths(url: str, path: str) -> None:
    assert path_of(url) == path


@pytest.mark.parametrize(
    "url", ["sqlite://", "sqlite:///", "sqlite://host/x.db", "sqlite:///x?mode=ro"]
)
def test_bad_sqlite_urls(url: str) -> None:
    with pytest.raises(StateError):
        open_store(url, "ns")


def test_redis_down_fails_closed_without_echoing_the_url() -> None:
    pytest.importorskip("redis")
    s = open_store("redis://:hunter2secret@127.0.0.1:1/0", "ns")
    started = time.monotonic()
    with pytest.raises(StateError) as info:
        s.get("k")
    assert time.monotonic() - started < 10
    assert "hunter2secret" not in str(info.value)
    s.close()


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
