"""A ``/mcp`` user's data-flow records in the shared state store.

An append-only log per user: ``mcp.flow:<user hash>:0``, ``:1``, ... Each entry holds the
arguments of the ``record_fingerprints`` calls one request made (fingerprints, never the text),
so replaying the log rebuilds what the gateway that wrote it had recorded, overflow included.
``set_if_absent`` appends, so two replicas that record at once lose nothing.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import threading
from dataclasses import dataclass, field
from typing import Any

from agentsec.flow.check import ValueLabels
from agentsec.flow.labels import Label
from agentsec.gateway.names import owner_key
from agentsec.sandbox import Session
from agentsec.state import StateStore

__all__ = ["FlowSession", "clear_user", "user_hash"]

_FP_HEX = 16  # one fingerprint (argchecks._fp) in hex
Fps = set[bytes] | None


def user_hash(user: str) -> str:
    # Hashed: names stay out of the store. owner_key: one person in every letter case.
    return hashlib.sha256(owner_key(user).encode()).hexdigest()[:32]


def _entry_key(user: str, n: int) -> str:
    return f"mcp.flow:{user_hash(user)}:{n}"


def _pack(fps: Fps) -> str | None:
    return None if fps is None else b"".join(fps).hex()


def _unpack(text: str) -> set[bytes]:
    data = bytes.fromhex(text)
    size = _FP_HEX // 2
    if len(text) % _FP_HEX or 2 * len(data) != len(text):  # fromhex skips spaces
        raise ValueError("shared MCP data-flow record is malformed")
    return {data[i : i + size] for i in range(0, len(data), size)}


def _unpack_or_none(text: str | None) -> Fps:
    return None if text is None else _unpack(text)


class _Labels(ValueLabels):
    def __init__(self, owner: FlowSession) -> None:
        super().__init__()
        self._owner = owner

    def record_fingerprints(self, label: Label, found: Fps, windows: set[bytes], urls: Fps) -> None:
        # Packed first: the call changes its arguments.
        row = ["label", sorted(label.sources), label.untrusted, label.sensitive]
        row += [_pack(found), _pack(windows), _pack(urls)]
        before, n = self.state, self._owner.note(row)
        super().record_fingerprints(label, found, windows, urls)
        if self.state == before:
            self._owner.pending.pop(n, None)


@dataclass
class FlowSession(Session):
    """A session that keeps what it records in ``pending`` until :meth:`save` stored it."""

    pending: dict[int, list[Any]] = field(default_factory=dict, repr=False)
    _ids: itertools.count[int] = field(default_factory=itertools.count, repr=False)
    _read: int = 0  # log entries taken in
    _log_lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)
    # Label rows read while no policy here has turned value labels on.
    _unlabeled: list[list[Any]] = field(default_factory=list, repr=False)

    def note(self, row: list[Any]) -> int:
        # Before the row is recorded: another request that then finds it recorded must also find
        # it pending, or it could hand the same value on before any store has it.
        n = next(self._ids)
        self.pending[n] = row
        return n

    def _flow_size(self) -> tuple[int, int, int, bool]:
        return (
            len(self.sensitive),
            len(self.dlp_sensitive),
            self.sensitive_windows,
            self.sensitive_overflow,
        )

    def record_fingerprints(
        self, source: str, found: Fps, windows: set[bytes], *, any_sink: bool = False
    ) -> None:
        before = self._flow_size()
        n = self.note(["data", source, any_sink, _pack(found), _pack(windows)])
        super().record_fingerprints(source, found, windows, any_sink=any_sink)
        if self._flow_size() == before:  # nothing new: a page read again must not grow the log
            self.pending.pop(n, None)

    def _new_labels(self) -> ValueLabels:
        labels = _Labels(self)
        for row in self._unlabeled:
            _replay_label(labels, row)
        self._unlabeled.clear()
        return labels

    def _replay(self, raw: bytes) -> None:
        rows = json.loads(raw)
        if not isinstance(rows, list) or not rows:
            raise ValueError("shared MCP data-flow record is malformed")
        for row in rows:
            match row:
                case ["data", str(source), bool(any_sink), str() | None as found, str(windows)]:
                    super().record_fingerprints(
                        source, _unpack_or_none(found), _unpack(windows), any_sink=any_sink
                    )
                case [
                    "label",
                    [*sources],
                    bool(untrusted),
                    bool(sensitive),
                    str() | None as found,
                    str(windows),
                    str() | None as urls,
                ] if all(isinstance(s, str) for s in sources) and (
                    urls is not None if untrusted else sensitive
                ):
                    for fps in (found, windows, urls):
                        _unpack_or_none(fps)  # refuse now, not when labels are turned on
                    with self.lock:  # _new_labels runs under it
                        if self.flow is None:
                            self._unlabeled.append(row)
                            continue
                    _replay_label(self.flow, row)
                case _:
                    raise ValueError("shared MCP data-flow record is malformed")

    def load(self, store: StateStore, user: str) -> None:
        """Take in what other replicas (or this one before a restart) recorded.

        shortcut: one store read per entry this process has not seen, so a user with thousands of
        recorded results waits on the first request after a restart; compact the log if it shows.
        """
        with self._log_lock:
            while (raw := store.get(_entry_key(user, self._read))) is not None:
                self._replay(raw)
                self._read += 1

    def save(self, store: StateStore, user: str) -> None:
        """Append what is pending. On an error it stays pending, for the next request."""
        with self._log_lock:
            batch = dict(self.pending)
            if not batch:
                return
            data = json.dumps(list(batch.values())).encode()
            while not store.set_if_absent(_entry_key(user, self._read), data):
                # Another replica appended first.
                raw = store.get(_entry_key(user, self._read))
                if raw is None:
                    raise ValueError("shared MCP data-flow log changed while it was read")
                self._replay(raw)
                self._read += 1
            self._read += 1
            for n in batch:
                self.pending.pop(n, None)


def _replay_label(labels: ValueLabels, row: list[Any]) -> None:
    _, sources, untrusted, sensitive, found, windows, urls = row
    label = Label(frozenset(sources), untrusted=untrusted, sensitive=sensitive)
    # The base class's: what comes from the store is not pending.
    ValueLabels.record_fingerprints(
        labels, label, _unpack_or_none(found), _unpack(windows), _unpack_or_none(urls)
    )


def clear_user(store: StateStore, user: str) -> bool:
    """Forget a user's stored MCP taint and data-flow records; True if there were any.

    For an operator, with every gateway on the store stopped: a running one still holds them.
    """
    n = 0
    while store.get(_entry_key(user, n)) is not None:
        n += 1
    taint = f"mcp.taint:{user_hash(user)}"
    existed = n > 0 or store.get(taint) is not None
    # Last entry first: one left behind a gap would never be read.
    for i in reversed(range(n)):
        store.delete(_entry_key(user, i))
    store.delete(taint)
    return existed
