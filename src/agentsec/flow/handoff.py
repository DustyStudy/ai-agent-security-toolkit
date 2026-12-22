"""Taint and labels across sub-agent and agent-to-agent (A2A) handoffs. See docs/MULTI_AGENT.md.

A :class:`~agentsec.sandbox.Session` per agent keeps each agent's taint to itself, so a
sub-agent that read a web page never taints the agent that later sends the email. The two
helpers here link them:

- :func:`child`: a session for a sub-agent in this process. It has its own call counters and
  plan, and shares the parent's taint, write-back (sensitive) records and value labels both
  ways: what the child reads taints the parent, and a tainted parent spawns a tainted child.
- :func:`shared_session`: a session whose taint lives in a :class:`~agentsec.state.StateStore`
  under a root conversation id, so it survives a restart and is seen by every replica and by a
  remote agent (A2A) that opens the same root on the same store. Its children share it too.

Taint is never cleared through these sessions: assigning ``tainted = False`` does nothing.
"""

from __future__ import annotations

import json
import math
import threading
import time
from typing import Any

from agentsec.sandbox.guard import Session
from agentsec.state import StateStore

__all__ = ["SharedSession", "child", "shared_session"]

# Write-back and value-label state a child reads and writes on its parent (in this process).
_PARENT_FIELDS = (
    "sensitive",
    "dlp_sensitive",
    "sensitive_sources",
    "sensitive_overflow",
    "sensitive_windows",
    "flow",
)


class _ParentTaint:
    def __init__(self, parent: Session) -> None:
        self.parent = parent

    def get(self) -> tuple[bool, list[str]]:
        return self.parent.tainted, list(self.parent.taint_sources)

    def add(self, source: str) -> None:
        self.parent.mark_untrusted(source)


class _StoreTaint:
    def __init__(self, store: StateStore, root: str, ttl: float | None) -> None:
        if not root:
            raise ValueError("root conversation id must not be empty")
        if ttl is not None and ttl <= 0:
            raise ValueError("ttl must be positive seconds or None")
        self.store, self.key, self.ttl = store, f"taint:{root}", ttl
        self._lock = threading.RLock()  # add() holds it while get() may refresh
        self._touched = -math.inf  # monotonic time this process last wrote the record

    def get(self) -> tuple[bool, list[str]]:
        raw = self.store.get(self.key)
        if raw is None:
            return False, []
        if self.ttl is not None and time.monotonic() - self._touched >= self.ttl / 4:
            # Every guarded call reads the taint: rewrite it so its TTL counts from the last
            # use, not the last write, and taint does not expire mid-conversation.
            with self._lock:  # re-read under add()'s lock so a source just added is kept
                raw = self.store.get(self.key) or raw
                self.store.set(self.key, raw, self.ttl)
                self._touched = time.monotonic()
        try:
            sources = json.loads(raw)
        except ValueError:
            sources = None
        if not isinstance(sources, list):
            return True, ["unreadable taint record"]  # fail closed
        return True, [str(s) for s in sources]

    def add(self, source: str) -> None:
        # shortcut: a read-modify-write; two replicas tainting the same root at once may drop
        # one source NAME (the key still exists, so taint itself is never lost). Use a
        # backend-side append if exact source lists across replicas ever matter.
        with self._lock:
            _, sources = self.get()
            if source not in sources:
                sources.append(source)
            self.store.set(self.key, json.dumps(sources).encode(), self.ttl)
            self._touched = time.monotonic()


class SharedSession(Session):
    """A :class:`Session` whose taint lives elsewhere: in a parent session or a state store.
    Make one with :func:`child` or :func:`shared_session`."""

    _home: _ParentTaint | _StoreTaint
    _parent: Session | None
    _ready: bool

    def __init__(self, home: _ParentTaint | _StoreTaint, parent: Session | None = None) -> None:
        object.__setattr__(self, "_home", home)
        object.__setattr__(self, "_parent", parent)
        object.__setattr__(self, "_ready", False)
        super().__init__()
        object.__setattr__(self, "_ready", True)

    def mark_untrusted(self, source: str) -> None:
        self._home.add(source)


def _taint_property(index: int) -> property:
    def get(self: SharedSession) -> Any:
        return self._home.get()[index]

    def set_(self: SharedSession, value: Any) -> None:
        pass  # Session's own init writes the defaults; taint is only added, never reset

    return property(get, set_)


def _parent_property(name: str) -> property:
    def get(self: SharedSession) -> Any:
        parent = self._parent
        return self.__dict__.get(name) if parent is None else getattr(parent, name)

    def set_(self: SharedSession, value: Any) -> None:
        parent = self._parent
        if parent is None:
            self.__dict__[name] = value
        elif self._ready:  # never let Session's init overwrite the parent's records
            setattr(parent, name, value)

    return property(get, set_)


# Set after the class body so the dataclass fields on Session keep their declared types.
SharedSession.tainted = _taint_property(0)  # type: ignore[assignment]
SharedSession.taint_sources = _taint_property(1)  # type: ignore[assignment]
for _name in _PARENT_FIELDS:
    setattr(SharedSession, _name, _parent_property(_name))


def child(parent: Session) -> Session:
    """A session for a sub-agent of ``parent``. See the module docstring."""
    home = parent._home if isinstance(parent, SharedSession) else _ParentTaint(parent)
    return SharedSession(home, parent)


def shared_session(store: StateStore, root: str, *, ttl: float | None = None) -> Session:
    """A session whose taint is kept in ``store`` under ``root``.

    ``root`` must come from the server side: derived from the authenticated caller, or an id
    the server issued and stored itself. Never take it from client input (a request field,
    header or A2A message the peer controls): a client that picks a fresh id gets a fresh,
    untainted session and escapes the taint rule. ``ttl``: seconds the taint record lives after
    its last use (None: forever). Every read of the taint (each guarded call) renews it, at
    most once per quarter of ``ttl`` per process, so taint expires only after the conversation
    has been idle for at least 3/4 of ``ttl``."""
    return SharedSession(_StoreTaint(store, root, ttl))
