"""Round 21 security fixes, gateway identity area.

1. offboard.run read the inbox without a lock and then cleared all of it, so an event recorded
   by a concurrent `token offboard` between the read and the clear was dropped silently.
"""

from __future__ import annotations

import sqlite3
import threading

from agentsec.gateway import offboard
from agentsec.gateway.tokens import TokenStore


class _Conn:
    """A connection that runs ``hook`` once, right after the inbox read in run()."""

    def __init__(self, real: sqlite3.Connection, hook) -> None:
        self._real, self._hook = real, hook

    def execute(self, sql, *args):
        cur = self._real.execute(sql, *args)
        if sql.startswith("SELECT kind, user, grp, first_seen FROM inbox") and self._hook:
            hook, self._hook = self._hook, None
            rows = cur.fetchall()  # release the read the way run() does, then race
            hook()
            return _Rows(rows)
        return cur

    def __enter__(self):
        self._real.__enter__()
        return self

    def __exit__(self, *exc):
        return self._real.__exit__(*exc)

    def __getattr__(self, name):
        return getattr(self._real, name)


class _Rows:
    def __init__(self, rows) -> None:
        self._rows = rows

    def fetchall(self):
        return self._rows


def test_an_event_recorded_during_another_run_is_not_dropped(tmp_path, monkeypatch):
    store = tmp_path / "t.db"
    TokenStore(store).close()
    ledger = tmp_path / "l.db"
    real_connect = sqlite3.connect
    other = threading.Thread(target=offboard.record, args=(ledger, [("user", "bob@corp", "")]))

    def race() -> None:
        # A second `token offboard` commits its event now; with the fix it waits for our lock.
        other.start()
        other.join(timeout=0.5)

    calls = {"n": 0}

    def connect_for_run(*a, **kw):
        calls["n"] += 1
        real = real_connect(*a, **kw)
        # 1: record() inside run(), 2: run()'s inbox connection, later: the other process.
        return _Conn(real, race) if calls["n"] == 2 else real

    monkeypatch.setattr(offboard.sqlite3, "connect", connect_for_run)
    offboard.run(ledger, [str(store)], [("user", "alice@corp", "")])
    other.join(timeout=10)
    assert not other.is_alive()
    monkeypatch.setattr(offboard.sqlite3, "connect", real_connect)

    offboard.run(ledger, [str(store)], [])  # the retry run any cron would make
    s = TokenStore(store)
    try:
        assert s.is_user_disabled("alice@corp")
        assert s.is_user_disabled("bob@corp")
    finally:
        s.close()
