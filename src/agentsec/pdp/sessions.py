"""PDP sessions in a :class:`~agentsec.state.StateStore`: taint and call counts that survive a
restart and that every replica sharing the store sees.

Each session is one JSON record (``{"calls": {tool: n}, "total": n, "taint": [source]}``).
A session is changed only under its lock: a store lease (``set_if_absent`` with a TTL, so a
crashed replica's lease runs out) taken inside one lock per process. The process lock also
serialises this process's audit writes, as the hook's lock file did; no lock file is used.
"""

from __future__ import annotations

import json
import secrets
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from agentsec.sandbox import Session
from agentsec.state import StateError, StateStore

__all__ = ["SessionBusy", "StoreSessions"]

LEASE_S = 30.0  # a crashed holder's lease runs out after this
WAIT_S = 10.0  # how long a check waits for another replica holding the session


class SessionBusy(StateError):
    """Another replica held the session past :data:`WAIT_S`: the check fails closed."""


class StoreSessions:
    """A :class:`agentsec.integrations.claude_code.SessionBackend` over a state store."""

    def __init__(
        self,
        store: StateStore,
        *,
        lock: threading.RLock | None = None,
        lease_s: float = LEASE_S,
        wait_s: float = WAIT_S,
    ) -> None:
        self._store = store
        self.lock = lock or threading.RLock()
        self._lease_s, self._wait_s = lease_s, wait_s

    @contextmanager
    def locked(self, session_id: str) -> Iterator[None]:
        key = f"lock:{session_id}"
        with self.lock:
            token = secrets.token_hex(16).encode()
            deadline = time.monotonic() + self._wait_s
            delay = 0.002
            while not self._store.set_if_absent(key, token, ttl=self._lease_s):
                if time.monotonic() >= deadline:
                    raise SessionBusy("session is busy on another PDP replica")
                time.sleep(delay)
                delay = min(delay * 2, 0.05)
            try:
                yield
            finally:
                # shortcut: get-then-delete is not atomic; a lease that expired and was taken
                # in between is deleted early. Holds last milliseconds against a 30 s lease.
                if self._store.get(key) == token:
                    self._store.delete(key)

    def _read(self, session_id: str) -> dict[str, Any]:
        raw = self._store.get(f"session:{session_id}")
        if raw is None:
            return {"calls": {}, "total": 0, "taint": []}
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
        return record

    def _write(self, session_id: str, record: dict[str, Any]) -> None:
        self._store.set(f"session:{session_id}", json.dumps(record, sort_keys=True).encode())

    def load(self, session_id: str) -> Session:
        record = self._read(session_id)
        session = Session(id=session_id)
        for name, n in record["calls"].items():
            session.calls[name] = n
        session.total_calls = record["total"]
        for source in record["taint"]:
            session.mark_untrusted(source)
        return session

    def record(self, session_id: str, call: str, untrusted: bool) -> None:
        record = self._read(session_id)
        record["calls"][call] = record["calls"].get(call, 0) + 1
        record["total"] += 1
        if untrusted and call not in record["taint"]:
            record["taint"].append(call)
        self._write(session_id, record)

    def taint(self, session_id: str, source: str) -> None:
        record = self._read(session_id)
        if source not in record["taint"]:
            record["taint"].append(source)
            self._write(session_id, record)
