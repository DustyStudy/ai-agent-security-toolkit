"""MCP state and sessions belong to one person in every letter case of the name (owner_key):
a proxy that passes the name as typed must not let a new spelling start clean or lock the
person out of their own session, and another person still gets nothing."""

from __future__ import annotations

import pytest

pytest.importorskip("mcp")

import httpx2  # noqa: E402

from tests.test_gateway_mcp import (  # noqa: E402, F401
    OPEN,
    Upstreams,
    ctx,
    direct,
    gateway,
    headers,
    raw_initialize,
    run,
)


def test_a_new_spelling_of_the_name_keeps_the_tainted_state(tmp_path):
    gw, cfg = direct(tmp_path, Upstreams())
    gw._caller(ctx(cfg, OPEN, user="alice"))[1].session.mark_untrusted("mcp:docs__search")
    _, state, _ = gw._caller(ctx(cfg, OPEN, user="ALICE"))
    assert state.session.tainted and len(gw._states) == 1


def test_a_session_is_the_same_person_in_any_letter_case(gateway):  # noqa: F811
    url, _, _, _ = gateway
    list_tools = {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}

    async def main():
        async with httpx2.AsyncClient(headers=headers("alice"), timeout=10) as alice:
            sid = await raw_initialize(alice, url)
        hdrs = {
            "Mcp-Session-Id": sid,
            "MCP-Protocol-Version": "2025-11-25",
            "Accept": "application/json, text/event-stream",
        }
        codes = []
        for who in ("Alice", "mallory"):
            async with httpx2.AsyncClient(headers=headers(who), timeout=10) as c:
                codes.append((await c.post(url, json=list_tools, headers=hdrs)).status_code)
        return codes

    assert run(main()) == [200, 404]
