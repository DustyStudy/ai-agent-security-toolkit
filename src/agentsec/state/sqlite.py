"""``sqlite:///path``: a store in one SQLite file, shared by every process on this host.

``sqlite:///state.db`` is relative to the working directory, ``sqlite:////var/lib/x.db`` (four
slashes) is absolute, and on Windows ``sqlite:///C:/agentsec/state.db``. The file is opened in
WAL mode, so readers do not block the writer; ``set_if_absent`` and ``incr`` are single
transactions, atomic across threads and processes. It survives a restart. It is not for a
network filesystem (WAL needs shared memory on one host): use Redis across hosts.

WAL checkpoints run in a background thread with its own connection, so a check does not pay
for one (SQLite's default runs one inside whichever commit crosses 1000 WAL pages, with its
fsyncs: a slow request every few hundred). A commit still checkpoints itself, as a backstop,
once the WAL reaches :data:`WAL_BACKSTOP_PAGES`: the file stays bounded when the background
thread cannot finish one under constant writes.

Expiry uses the wall clock, because a monotonic clock is not shared between processes: a
clock stepped backwards keeps entries alive longer, never shorter. Expired rows read as absent
and are purged now and then.
"""

from __future__ import annotations

import logging
import os
import random
import sqlite3
import threading
import time
import weakref
from collections.abc import Callable
from pathlib import Path
from typing import Any

from agentsec import _files
from agentsec.state import StateError, prefix

__all__ = ["SqliteStore", "open"]

_LOG = logging.getLogger("agentsec.state")

BUSY_TIMEOUT_S = 10.0  # a writer waits this long for another process's transaction
PURGE_EVERY = 256  # writes between sweeps of expired rows
CHECKPOINT_EVERY_S = 0.5  # how often the background thread checkpoints the WAL
WAL_BACKSTOP_PAGES = 10_000  # about 40 MB of WAL: past it, a commit checkpoints itself

# A rowid table, with ``expires`` before ``value``: the PDP keeps values of several MB, and a key
# lookup or a purge must not read them. WITHOUT ROWID, as before 1.3, a lookup read each large row
# it passed on the way to its own.
_SCHEMA = "CREATE TABLE {} (key TEXT PRIMARY KEY NOT NULL, expires REAL, value BLOB NOT NULL)"
# Not INSERT OR REPLACE: that takes the old row and its index entry out and puts new ones in.
_PUT = (
    "INSERT INTO kv (key, value, expires) VALUES (?, ?, ?) "
    "ON CONFLICT(key) DO UPDATE SET value = excluded.value, expires = excluded.expires"
)


class SqliteStore:
    def __init__(
        self, path: str | Path, namespace: str, *, clock: Callable[[], float] = time.time
    ) -> None:
        self._prefix = prefix(namespace)
        self._now = clock
        self._lock = threading.Lock()  # one connection, shared by this process's threads
        self._writes = 0
        path = str(path)
        if path != ":memory:":
            _create_private(Path(path))
        try:
            # Autocommit (isolation_level=None): transactions are the explicit BEGIN IMMEDIATE.
            self._db: sqlite3.Connection | None = sqlite3.connect(
                path, timeout=BUSY_TIMEOUT_S, isolation_level=None, check_same_thread=False
            )
        except sqlite3.Error as exc:
            raise StateError(f"sqlite state store {path!r}: {exc}") from None
        try:
            _setup(self._db, path)
        except BaseException:
            self._db.close()
            raise
        self._stop = threading.Event()
        self._checkpointer: threading.Thread | None = None
        if path != ":memory:":
            self._checkpointer = threading.Thread(
                target=_checkpoint_loop,
                args=(path, self._stop),
                name="agentsec-state-checkpoint",
                daemon=True,
            )
            self._checkpointer.start()
            # A store dropped without close(), or still open at exit (finalize runs at atexit),
            # stops AND joins its thread: one left inside SQLite during interpreter
            # finalization can crash the process (SIGSEGV seen on macOS).
            weakref.finalize(self, _stop_checkpointer, self._stop, self._checkpointer)

    def _key(self, key: str) -> str:
        return self._prefix + key

    def _expires(self, ttl: float | None) -> float | None:
        if ttl is None:
            return None
        if ttl <= 0:
            raise ValueError("ttl must be positive seconds, or None for no expiry")
        return self._now() + ttl

    def _run(self, fn: Callable[[sqlite3.Connection], Any]) -> Any:
        with self._lock:
            if self._db is None:
                raise StateError("state store is closed")
            try:
                return fn(self._db)
            except sqlite3.Error as exc:
                # Locked past the timeout, disk full, a corrupt file: callers fail closed.
                raise StateError(f"sqlite state store: {exc}") from None

    def _wrote(self, db: sqlite3.Connection) -> None:
        self._writes += 1
        if self._writes % PURGE_EVERY == 0:
            try:
                db.execute(
                    "DELETE FROM kv WHERE expires IS NOT NULL AND expires <= ?", (self._now(),)
                )
            except sqlite3.Error as exc:  # housekeeping: the write itself went through
                _LOG.warning("sqlite state store: purge of expired rows failed: %s", exc)

    def get(self, key: str) -> bytes | None:
        def run(db: sqlite3.Connection) -> bytes | None:
            row = db.execute(
                "SELECT value FROM kv WHERE key = ? AND (expires IS NULL OR expires > ?)",
                (self._key(key), self._now()),
            ).fetchone()
            return None if row is None else bytes(row[0])

        result: bytes | None = self._run(run)
        return result

    def set(self, key: str, value: bytes, ttl: float | None = None) -> None:
        expires = self._expires(ttl)

        def run(db: sqlite3.Connection) -> None:
            db.execute(_PUT, (self._key(key), bytes(value), expires))
            self._wrote(db)

        self._run(run)

    def set_if_absent(self, key: str, value: bytes, ttl: float | None = None) -> bool:
        expires = self._expires(ttl)

        def run(db: sqlite3.Connection) -> bool:
            # One statement, so atomic: insert, or take over a row only if it has expired.
            cur = db.execute(
                _PUT + " WHERE kv.expires IS NOT NULL AND kv.expires <= ?",
                (self._key(key), bytes(value), expires, self._now()),
            )
            self._wrote(db)
            return cur.rowcount == 1

        stored: bool = self._run(run)
        return stored

    def incr(self, key: str, amount: int = 1, ttl: float | None = None) -> int:
        expires = self._expires(ttl)

        def run(db: sqlite3.Connection) -> int:
            k = self._key(key)
            db.execute("BEGIN IMMEDIATE")  # takes the write lock first: no lost update
            try:
                now = self._now()
                row = db.execute(
                    "SELECT value, expires FROM kv WHERE key = ? "
                    "AND (expires IS NULL OR expires > ?)",
                    (k, now),
                ).fetchone()
                if row is None:
                    value, deadline = amount, expires
                else:
                    try:
                        value = int(bytes(row[0])) + amount
                    except ValueError:
                        raise StateError(f"state key {key!r} does not hold an integer") from None
                    deadline = row[1]  # an existing key keeps its window
                db.execute(_PUT, (k, str(value).encode(), deadline))
                self._wrote(db)
                db.execute("COMMIT")
            except BaseException:
                db.execute("ROLLBACK")
                raise
            return value

        result: int = self._run(run)
        return result

    def delete(self, key: str) -> None:
        self._run(lambda db: db.execute("DELETE FROM kv WHERE key = ?", (self._key(key),)))

    def compare_and_delete(self, key: str, expected: bytes) -> bool:
        def run(db: sqlite3.Connection) -> bool:
            # One statement, so atomic across processes. Expired, not deleted: a lease is released
            # after each check and taken again, and an expired row is only rewritten in place.
            cur = db.execute(
                "UPDATE kv SET expires = 0 "
                "WHERE key = ? AND value = ? AND (expires IS NULL OR expires > ?)",
                (self._key(key), bytes(expected), self._now()),
            )
            return cur.rowcount == 1

        deleted: bool = self._run(run)
        return deleted

    def set_fenced(
        self, key: str, value: bytes, fence_key: str, fence_value: bytes, ttl: float | None = None
    ) -> bool:
        expires = self._expires(ttl)

        def run(db: sqlite3.Connection) -> bool:
            now = self._now()
            # One statement: written only while the fence row holds fence_value.
            cur = db.execute(
                "INSERT INTO kv (key, value, expires) SELECT ?, ?, ? WHERE EXISTS ("
                "SELECT 1 FROM kv WHERE key = ? AND value = ? AND (expires IS NULL OR expires > ?)) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value, expires = excluded.expires",
                (
                    self._key(key),
                    bytes(value),
                    expires,
                    self._key(fence_key),
                    bytes(fence_value),
                    now,
                ),
            )
            self._wrote(db)
            return cur.rowcount == 1

        stored: bool = self._run(run)
        return stored

    def close(self) -> None:
        self._stop.set()
        if self._checkpointer is not None:
            self._checkpointer.join(timeout=BUSY_TIMEOUT_S)
        with self._lock:
            if self._db is not None:
                self._db.close()
                self._db = None


def _stop_checkpointer(stop: threading.Event, thread: threading.Thread) -> None:
    stop.set()
    if thread is not threading.current_thread():
        thread.join(timeout=BUSY_TIMEOUT_S)


def _checkpoint_loop(path: str, stop: threading.Event) -> None:
    """PASSIVE checkpoints off the request path: they never wait for, or block, a writer."""
    try:
        db = sqlite3.connect(path, timeout=0, isolation_level=None, check_same_thread=False)
    except sqlite3.Error:
        return  # the backstop in the writers' connection still bounds the WAL
    try:
        while not stop.wait(CHECKPOINT_EVERY_S):
            try:
                db.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchall()
            except sqlite3.Error:
                pass  # busy (another process is checkpointing) or the file is gone: next turn
    finally:
        db.close()


def _setup(db: sqlite3.Connection, path: str) -> None:
    """WAL mode and the table, retried while another process is setting up the same file.

    Switching to WAL needs the file to itself, and SQLite answers "database is locked" at once
    there instead of waiting out the busy timeout: replicas starting together would fail.
    """
    deadline = time.monotonic() + BUSY_TIMEOUT_S
    while True:
        try:
            mode = db.execute("PRAGMA journal_mode=WAL").fetchone()[0]
            if str(mode).lower() == "wal" or path == ":memory:":
                db.execute("PRAGMA synchronous=NORMAL")
                # The background thread checkpoints; this is only the backstop.
                db.execute(f"PRAGMA wal_autocheckpoint={WAL_BACKSTOP_PAGES}")
                _create_table(db)
                return
            error = f"journal mode is {mode!r}, not WAL"  # another process held the file
        except sqlite3.OperationalError as exc:
            if "locked" not in str(exc) and "busy" not in str(exc):
                raise StateError(f"sqlite state store {path!r}: {exc}") from None
            error = str(exc)
        except sqlite3.Error as exc:
            raise StateError(f"sqlite state store {path!r}: {exc}") from None
        if time.monotonic() >= deadline:
            raise StateError(f"sqlite state store {path!r}: {error}")
        time.sleep(0.005 + random.random() * 0.02)  # noqa: S311 - jitter, not a secret


def _create_table(db: sqlite3.Connection) -> None:
    """Create ``kv``, or copy one made WITHOUT ROWID into the present form. The name and columns
    stay, so an older process that has the file open, or opens it later, goes on working."""
    found = "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'kv'"
    row = db.execute(found).fetchone()
    if row is not None and "WITHOUT ROWID" not in row[0]:
        return
    db.execute("BEGIN IMMEDIATE")
    try:
        row = db.execute(found).fetchone()  # again: another process may have just done it
        if row is None:
            db.execute(_SCHEMA.format("kv"))
        elif "WITHOUT ROWID" in row[0]:
            db.execute(_SCHEMA.format("kv_new"))
            db.execute(
                "INSERT INTO kv_new (key, value, expires) SELECT key, value, expires FROM kv"
            )
            db.execute("DROP TABLE kv")
            db.execute("ALTER TABLE kv_new RENAME TO kv")
        db.execute("COMMIT")
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise


def _create_private(path: Path) -> None:
    """Create the file owner-only (0600 on POSIX): it holds taint and replay state. A file
    that already exists is set to 0600 too."""
    try:
        _files.make_dirs(path.parent)
        fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            if os.name == "posix":
                os.chmod(fd, 0o600)  # by descriptor: the file just opened
        finally:
            os.close(fd)
    except OSError as exc:
        raise StateError(f"sqlite state store {str(path)!r}: {exc}") from None


def path_of(url: str) -> str:
    """The file a ``sqlite:///...`` URL names (SQLAlchemy's convention)."""
    scheme, sep, rest = url.partition("://")
    if scheme.lower() != "sqlite" or not sep or not rest.startswith("/") or len(rest) < 2:
        raise StateError(f"sqlite state url must be sqlite:///path, got {url!r}")
    path = rest[1:]  # sqlite:///rel.db -> rel.db, sqlite:////abs.db -> /abs.db
    if "?" in path or "#" in path:
        raise StateError("sqlite state url takes no query or fragment")
    return path


def open(url: str, namespace: str) -> SqliteStore:  # noqa: A001 - the backend entry point
    return SqliteStore(path_of(url), namespace)
