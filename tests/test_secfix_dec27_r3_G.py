"""December 27 review, round 3, lane G: one failed /mcp call cut off the same user's listing."""

from __future__ import annotations

import asyncio
import contextlib

import pytest

pytest.importorskip("mcp")
pytest.importorskip("uvicorn")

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
