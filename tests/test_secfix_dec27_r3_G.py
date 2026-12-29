"""December 27 review, round 3, lane G: one failed /mcp call cut off the same user's listing."""

from __future__ import annotations

import asyncio
import contextlib

import pytest

pytest.importorskip("mcp")
pytest.importorskip("uvicorn")

from agentsec.gateway import mcp as gwmcp  # noqa: E402
from tests.test_gateway_mcp import ctx  # noqa: E402
from tests.test_gateway_mcp import run as run_async  # noqa: E402
from tests.test_secfix_dec27_r2_F import Watched, call_only, g  # noqa: E402, F401


@pytest.fixture
def held(g, monkeypatch):  # noqa: F811
    """``g`` whose docs listings wait: each sets ``g.asked`` and goes on after ``g.answer``."""
    g.asked, g.answer, g.closed = asyncio.Event(), asyncio.Event(), []
    real, connect = Watched.list_tools, g.ups.connect

    async def list_tools(self, **kwargs):
        if self.name == "docs":
            g.asked.set()
            await g.answer.wait()
            if self in g.closed:
                raise ConnectionError("cut off")
        return await real(self, **kwargs)

    @contextlib.asynccontextmanager
    async def watched(upstream, timeout, max_bytes):
        async with connect(upstream, timeout, max_bytes) as client:
            try:
                yield client
            finally:
                g.closed.append(client)

    monkeypatch.setattr(Watched, "list_tools", list_tools)
    g.gw._connector = watched
    return g


async def names(g):  # noqa: F811
    return [t.name for t in (await g.gw._list_tools(ctx(g.cfg, g.rules), None)).tools]


async def open_docs(g):  # noqa: F811
    """List once; returns alice's state and the key of her docs client."""
    g.answer.set()
    assert await names(g) == ["docs__search", "mail__send"]
    g.asked.clear()
    g.answer.clear()
    state = g.gw._states["alice"]
    return state, next(k for k in state.clients if k[1] == "docs")


def test_a_failed_call_does_not_cut_off_a_running_listing(held):
    async def main():
        state, key = await open_docs(held)
        old = state.clients[key]
        listing = asyncio.create_task(names(held))
        await held.asked.wait()
        held.ups.fail_calls = 1
        assert await call_only(held, "docs__search", q="a") == "upstream error"
        assert key not in state.clients  # the next request gets a new connection
        await asyncio.sleep(0.05)
        assert not held.closed
        held.answer.set()
        assert await listing == ["docs__search", "mail__send"]
        await asyncio.sleep(0.05)
        assert len(held.closed) == 1  # closed once the listing is through
        assert await call_only(held, "docs__search", q="b") == "results for b"
        assert state.clients[key] is not old

    run_async(main())


@pytest.mark.parametrize("times", [1, 2])
def test_a_call_whose_listing_lost_its_client_is_still_sent(held, times):
    async def main():
        state, key = await open_docs(held)
        state.listed.clear()  # as after a reconnect
        call = asyncio.create_task(call_only(held, "docs__search", q="good"))
        for _ in range(times):
            await held.asked.wait()
            held.asked.clear()
            state.failed(key, state.clients[key])  # another request's failure
            held.answer.set()
            await asyncio.sleep(0)
            held.answer.clear()
        held.answer.set()
        assert await call == "results for good"
        assert key in state.listed

    run_async(main())


def test_a_listing_that_fails_or_is_cancelled_holds_no_connection(held):
    async def main():
        state, key = await open_docs(held)
        listing = asyncio.create_task(names(held))
        await held.asked.wait()
        listing.cancel()
        with pytest.raises(asyncio.CancelledError):
            await listing
        assert not any(c._calls for c in state.connections.values())
        held.closed.append(state.clients[key]._client._client)  # the upstream ended it
        held.answer.set()
        assert await names(held) == ["mail__send"]
        await asyncio.sleep(0.05)
        assert len(held.closed) == 2 and key not in state.clients

    run_async(main())


def docs_only(state):
    """The next calls skip the first whole listing, under both sets of rules used here."""
    group = next(iter(state.split))[1]
    state.split = {(rev, group): set() for rev in ("r1", "r2")}


def test_requests_under_two_sets_of_rules_do_not_cut_each_other_off(held):
    """Two groups of one user, or a policy change between two calls."""

    async def main():
        state, key = await open_docs(held)
        docs_only(state)
        state.listed.clear()
        opened = held.ups.opened
        calls = []
        for rev in ("r1", "r2"):
            calls.append(asyncio.create_task(call_only(held, "docs__search", rev, q=rev)))
            await held.asked.wait()
            held.asked.clear()
        held.answer.set()
        assert await asyncio.gather(*calls) == ["results for r1", "results for r2"]
        assert held.ups.opened == opened + 1
        assert key in state.connections
        # What no request uses still closes when the next rules connect.
        assert await call_only(held, "docs__search", "r3", q="c") == "results for c"
        await asyncio.sleep(0.05)
        assert {rev for (rev, _), _ in state.connections} == {"r3"}
        assert held.ups.opened - len(held.closed) == len(state.connections)

    run_async(main())


def test_a_connection_in_use_when_a_new_bundle_connects_closes_when_the_user_idles(held):
    """The limit docs/GATEWAY.md names under Failure."""

    async def main():
        state, key = await open_docs(held)
        docs_only(state)
        held.answer.set()
        old = state.connections[key]
        with old.calling():  # as a running call or listing
            assert await call_only(held, "docs__search", "r2", q="a") == "results for a"
        assert await call_only(held, "docs__search", "r2", q="b") == "results for b"
        assert state.connections[key] is old and not old._closed
        now = held.gw._clock() + held.cfg.mcp_session_idle_s + 1
        held.gw._clock = lambda: now
        held.gw._sweep()
        await asyncio.sleep(0.05)
        assert not state.connections and held.ups.opened == len(held.closed)

    run_async(main())


def test_a_waiting_request_and_a_later_one_share_one_connection(held):
    """Other rules closed the idle client while a request waited for its turn: that request and
    the next one both connected, and nothing could close the connection that lost."""

    async def main():
        state, key = await open_docs(held)
        docs_only(state)
        held.answer.set()
        connect = held.gw._connector

        @contextlib.asynccontextmanager
        async def slow(*args):
            await asyncio.sleep(0.05)
            async with connect(*args) as client:
                yield client

        state.listed.clear()
        lock = state.locks.setdefault(key, asyncio.Lock())
        async with lock:
            first = asyncio.create_task(call_only(held, "docs__search", q="a"))
            while not lock._waiters:
                await asyncio.sleep(0.01)
            assert await call_only(held, "docs__search", "r2", q="b") == "results for b"
            assert key not in state.connections
            held.gw._connector = slow
            second = asyncio.create_task(call_only(held, "docs__search", q="c"))
            await asyncio.sleep(0.02)
        assert await asyncio.gather(first, second) == ["results for a", "results for c"]
        await asyncio.sleep(0.05)
        assert held.ups.opened - len(held.closed) == len(state.connections)
        del lock
        assert not state.locks  # none stays behind for rules that are gone

    run_async(main())


def test_a_call_whose_listings_keep_losing_their_client_gives_up(held, monkeypatch):
    async def main():
        state, key = await open_docs(held)
        state.listed.clear()
        held.answer.set()
        listed, real = [], Watched.list_tools

        async def dropped(self, **kwargs):
            listed.append(self)
            if len(listed) < 20:
                state.failed(key, state.clients[key])
            return await real(self, **kwargs)

        monkeypatch.setattr(Watched, "list_tools", dropped)
        assert await call_only(held, "docs__search", q="a") == "upstream error"
        assert len(listed) == 3
        monkeypatch.setattr(Watched, "list_tools", real)
        assert not held.gw._hung
        assert await call_only(held, "docs__search", q="b") == "results for b"

    run_async(main())


def test_listings_that_answered_do_not_make_an_upstream_a_hanging_one(held, monkeypatch):
    monkeypatch.setattr(gwmcp, "LISTING_S", 2.0)  # hanging: no answer for half of this

    async def main():
        state, key = await open_docs(held)
        state.listed.clear()
        held.answer.set()
        drops, real = [1, 1], Watched.list_tools

        async def slow(self, **kwargs):
            if not drops:
                raise ConnectionError("restarting")
            drops.pop()
            await asyncio.sleep(0.9)
            state.failed(key, state.clients[key])
            return await real(self, **kwargs)

        monkeypatch.setattr(Watched, "list_tools", slow)
        assert await call_only(held, "docs__search", q="a") == "upstream error"
        assert not drops and not held.gw._hung

    run_async(main())
