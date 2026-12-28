"""PDP sessions in a :class:`~agentsec.state.StateStore`: taint and call counts that survive a
restart and that every replica sharing the store sees.

Each session is one JSON record (``{"calls": {tool: n}, "total": n, "taint": [source]}``,
plus ``times``, the wall-clock times of the calls inside the ``rate_limit`` window, and ``flow``,
the write-back data-flow fingerprints of sensitive results, hex-encoded). The fingerprints of
untrusted results (``flow.value_labels``) have a record of their own, ``labels:<id>``, which only
the calls they can refuse read: it grows with every page the session fetched.
A session is changed only under its lease (``set_if_absent`` with a TTL, so a crashed
replica's lease runs out), which threads, processes and replicas all honour. The lease is
fenced: each write is ``set_fenced`` on the lease's own token, and release is
``compare_and_delete``, so a check that ran past its lease fails closed instead of
overwriting the next holder's state or deleting its lease. Threads of one
process queue on an in-process lock first, so parallel checks of one session (an agent making
parallel tool calls) wait their turn instead of polling the store. Different sessions never
wait for each other, and no lock file is used. Audit appends need no lock here:
AuditLogger serialises a file's chain within a process (give each process its own file).
"""

from __future__ import annotations

import copy
import hashlib
import json
import secrets
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager, nullcontext
from typing import Any

from agentsec.flow.check import ValueLabels
from agentsec.sandbox import Session
from agentsec.state import StateError, StateStore

__all__ = ["SessionBusy", "StoreSessions", "session_key"]

LEASE_S = 30.0  # a crashed holder's lease runs out after this
WAIT_S = 10.0  # how long a check waits for another replica holding the session
BRIEF_S = 0.25  # how much of that it waits before it gives its slot back


def session_key(caller: str, session: str | None = None) -> str:
    """The store id of ``caller``'s session (or of the session its credential bound)."""
    # Callers share no state: one caller cannot taint, or reset, another's session.
    bound = "" if session is None else f"\0{session}"
    return hashlib.sha256(f"{caller}{bound}".encode()).hexdigest()


_FLOW_LISTS = ("sensitive", "dlp_sensitive", "sources")
# Sources are for the reasons people read, but callers choose them (``source``, an undeclared
# tool's name) and nothing expires them.
MAX_SOURCE_CHARS = 200
MAX_SOURCES = 64


def _sources(names: list[str]) -> list[str]:
    """``names`` cut, without repeats, and capped. Never empty when ``names`` is not: a session
    is tainted when its list holds anything."""
    return list(dict.fromkeys(n[:MAX_SOURCE_CHARS] for n in names))[:MAX_SOURCES]


def _str_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(x, str) for x in value)


class SessionBusy(StateError):
    """Another replica held the session past :data:`WAIT_S`: the check fails closed."""


class StoreSessions:
    """A :class:`agentsec.integrations.claude_code.SessionBackend` over a state store."""

    def __init__(
        self,
        store: StateStore,
        *,
        lease_s: float = LEASE_S,
        wait_s: float = WAIT_S,
    ) -> None:
        self._store = store
        self._lease_s, self._wait_s = lease_s, wait_s
        # Entered around a wait that uses no CPU: gives this thread's slot for large checks back
        # and takes a new one after. Its value is true if there was one. The server sets it.
        self.idle: Callable[[], AbstractContextManager[object]] = nullcontext
        # Entered, before a session's lease, around a check that reads labels of this many bytes:
        # waits for a slot for large checks if they are many. The server sets it.
        self.turn: Callable[[int], AbstractContextManager[object]] = nullcontext
        # session id -> [lock, users]; an entry lives only while some thread wants the session
        self._local: dict[str, list[Any]] = {}
        self._local_guard = threading.Lock()
        # session id -> this instance's lease token (one thread per session holds it)
        self._held: dict[str, bytes] = {}
        self._with_labels = False
        self._parsed: tuple[bytes, ValueLabels] | None = None

    def with_labels(self) -> StoreSessions:
        """These sessions (same locks and leases), whose :meth:`load` also reads value labels. For
        one check: labels that did not change since it last read them are not parsed again."""
        out = copy.copy(self)
        out._with_labels = True
        return out

    @contextmanager
    def locked(self, session_id: str) -> Iterator[None]:
        with self._local_guard:
            entry = self._local.setdefault(session_id, [threading.Lock(), 0])
            entry[1] += 1
        try:
            token = self._wait(entry[0], session_id)
            try:
                yield
            finally:
                self._drop(entry[0], session_id, token)
        finally:
            with self._local_guard:
                entry[1] -= 1
                if not entry[1]:
                    del self._local[session_id]

    def _wait(self, lock: threading.Lock, session_id: str) -> bytes:
        """Take the session, or raise SessionBusy. A long wait is spent in :attr:`idle`. If that
        gave a slot back, the session is let go before a new slot is asked for (that wait can
        outlast a lease), then tried again."""
        deadline = time.monotonic() + self._wait_s
        token = self._take(lock, session_id, min(BRIEF_S, self._wait_s))
        while token is None:
            with self.idle() as gave_back:
                token = self._take(lock, session_id, max(0.0, deadline - time.monotonic()))
                busy = token is None
                if gave_back and token is not None:
                    self._drop(lock, session_id, token)
                    token = None
            if busy:
                raise SessionBusy("session is busy (another check of it is still running)")
            if token is None:
                token = self._take(lock, session_id, BRIEF_S)
        return token

    def _take(self, lock: threading.Lock, session_id: str, wait_s: float) -> bytes | None:
        """The token of a new lease on the session, or None if it stayed busy for ``wait_s``."""
        deadline = time.monotonic() + wait_s
        # Polling the store alone starves threads: the holder's own next check usually
        # wins the lease again, and 4 parallel checks of one session had a p99 of 78 ms.
        if not lock.acquire(timeout=wait_s):
            return None
        token: bytes | None = None
        try:
            # The store lease, which other processes and replicas honour.
            new, delay = secrets.token_hex(16).encode(), 0.001
            while not self._store.set_if_absent(f"lock:{session_id}", new, ttl=self._lease_s):
                if time.monotonic() >= deadline:
                    return None
                time.sleep(delay)
                delay = min(delay * 2, 0.02)
            self._held[session_id] = token = new
            return token
        finally:
            if token is None:
                lock.release()

    def _drop(self, lock: threading.Lock, session_id: str, token: bytes) -> None:
        try:
            del self._held[session_id]
            # Atomic: a lease that expired and was taken since is the new holder's to delete.
            self._store.compare_and_delete(f"lock:{session_id}", token)
        finally:
            lock.release()

    def _read(self, session_id: str) -> dict[str, Any]:
        raw = self._store.get(f"session:{session_id}")
        if raw is None:
            return {"calls": {}, "total": 0, "taint": [], "times": [], "flow": {}}
        record = json.loads(raw)
        calls, total, taint = record.get("calls"), record.get("total"), record.get("taint")
        # A corrupt record raises, which blocks: it must never read as a clean session.
        if not (
            isinstance(calls, dict)
            and all(isinstance(k, str) and type(v) is int for k, v in calls.items())
            and type(total) is int
            and isinstance(taint, list)
            and all(isinstance(t, str) for t in taint)
        ):
            raise ValueError("PDP session record is malformed")
        times, flow = record.setdefault("times", []), record.setdefault("flow", {})
        if not (
            isinstance(times, list)
            and all(type(t) in (int, float) for t in times)
            and isinstance(flow, dict)
            and all(_str_list(flow.get(k, [])) for k in _FLOW_LISTS)
            and type(flow.get("overflow", False)) is bool
            and type(flow.get("windows", 0)) is int
        ):
            raise ValueError("PDP session record is malformed")
        # Also a record written before the caps: it shrinks at its next write.
        record["taint"] = _sources(taint)
        if "sources" in flow:
            flow["sources"] = _sources(flow["sources"])
        return record

    def _write(self, session_id: str, record: dict[str, Any], kind: str = "session") -> None:
        # Fenced by the lease token: a check that outlived its lease (taken over since) must
        # not overwrite the new holder's taint or counts. It fails closed instead.
        token = self._held.get(session_id)
        data = json.dumps(record, sort_keys=True).encode()
        if token is None or not self._store.set_fenced(
            f"{kind}:{session_id}", data, f"lock:{session_id}", token
        ):
            raise SessionBusy("session lease lost (the check ran past it); not written")

    def load(self, session_id: str) -> Session:
        record = self._read(session_id)
        session = Session(id=session_id)
        for name, n in record["calls"].items():
            session.calls[name] = n
        session.total_calls = record["total"]
        for source in record["taint"]:
            session.mark_untrusted(source)
        # Stored as wall-clock times (replicas share no monotonic clock), read back onto this
        # process's monotonic clock, which ToolGuard's rate check reads.
        # shortcut: clock skew between replicas shifts the window by the skew; fine under NTP.
        offset = time.monotonic() - time.time()
        session.call_times.extend(sorted(t + offset for t in record["times"]))
        flow = record["flow"]
        session.sensitive = {bytes.fromhex(x) for x in flow.get("sensitive", [])}
        session.dlp_sensitive = {bytes.fromhex(x) for x in flow.get("dlp_sensitive", [])}
        session.sensitive_sources = list(flow.get("sources", []))
        session.sensitive_overflow = flow.get("overflow", False)
        session.sensitive_windows = flow.get("windows", 0)
        if self._with_labels:
            session.flow = self.load_labels(session_id)
        return session

    def load_labels(self, session_id: str) -> ValueLabels:
        """What the session's untrusted results held (``flow.value_labels``)."""
        raw = self._store.get(f"labels:{session_id}")
        if raw is None:
            return ValueLabels()
        if self._parsed is not None and self._parsed[0] == raw:
            return self._parsed[1]
        labels = ValueLabels.from_record(json.loads(raw))
        if self._with_labels:
            self._parsed = raw, labels
        return labels

    def labels_turn(self, session_id: str) -> AbstractContextManager[object]:
        """:attr:`turn` for the labels the session has now. Enter it before :meth:`locked`."""
        return self.turn(len(self._store.get(f"labels:{session_id}") or b""))

    def save_labels(self, session_id: str, labels: ValueLabels) -> None:
        """Store what :meth:`load_labels` gave and more was recorded in (under :meth:`locked`)."""
        record = labels.to_record()
        self._write(session_id, {**record, "sources": _sources(record["sources"])}, "labels")

    def save_flow(self, session_id: str, session: Session) -> None:
        """Store ``session``'s write-back data-flow state (call under :meth:`locked`)."""
        record = self._read(session_id)
        record["flow"] = {
            "sensitive": sorted(x.hex() for x in session.sensitive),
            "dlp_sensitive": sorted(x.hex() for x in session.dlp_sensitive),
            "sources": _sources(session.sensitive_sources),
            "overflow": session.sensitive_overflow,
            "windows": session.sensitive_windows,
        }
        self._write(session_id, record)

    def record(
        self, session_id: str, call: str, untrusted: bool, *, window_s: float | None = None
    ) -> None:
        """``window_s``: the ``rate_limit`` window; only call times inside it are kept, the
        only ones the rate check counts. None (no ``rate_limit``) keeps none, as ToolGuard.
        Every check parses this record, so it must not grow with the session."""
        record = self._read(session_id)
        record["calls"][call] = record["calls"].get(call, 0) + 1
        record["total"] += 1
        if window_s is None:
            record["times"] = []
        else:
            now = time.time()
            record["times"] = [t for t in record["times"] if t > now - window_s] + [now]
        if untrusted:
            record["taint"] = _sources([*record["taint"], call])
        self._write(session_id, record)

    def taint(self, session_id: str, source: str) -> None:
        record = self._read(session_id)
        taint = _sources([*record["taint"], source])
        if taint != record["taint"]:
            record["taint"] = taint
            self._write(session_id, record)

    def clear(self, caller: str, session: str | None = None) -> bool:
        """Drop ``caller``'s session (taint, call counts, data flow); True if there was one.

        An operator's deliberate reset: no client request can do this.
        """
        sid = session_key(caller, session)
        with self.locked(sid):
            keys = (f"session:{sid}", f"labels:{sid}")
            existed = any(self._store.get(key) is not None for key in keys)
            # shortcut: the delete is not fenced (no fenced delete in StateStore); an operator
            # reset that stalls past the 30 s lease could drop a newer check's taint.
            for key in keys:
                self._store.delete(key)
        return existed
