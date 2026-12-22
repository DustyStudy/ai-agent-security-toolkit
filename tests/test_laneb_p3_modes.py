"""Lane B pass 3: what a flagged (poisoned-looking) tool definition costs in each mode."""

from __future__ import annotations

import pytest

from tests.test_laneb_p3_toolpoison import POISONED
from tests.test_litellm_policy import (
    WHO,
    _chat,
    _records,
    _tool,
    setup,  # noqa: F401  (fixture)
)


def test_litellm_monitor_mode_forwards_a_flagged_tool_and_audits_it(setup, tmp_path):  # noqa: F811
    data = _chat("hi", tools=[_tool("search", POISONED["invariant-tpa"]), _tool("send_email")])
    edits, _ = setup(agentsec_mode="monitor").check_request(data, "acompletion", WHO)
    assert edits == [] and [t["function"]["name"] for t in data["tools"]] == [
        "search",
        "send_email",
    ]
    assert _records(tmp_path, "litellm_tool_definition_flagged")[0]["data"]["tools"] == ["search"]
    assert _records(tmp_path, "litellm_tools_removed")[0]["data"]["enforced"] is False


def test_mcp_endpoint_drops_a_flagged_tool_in_monitor_mode_too(tmp_path):
    # Documented (docs/GATEWAY.md, MCP section): mode: monitor does not apply to /mcp tool
    # calls; a tool that fails the listing scan is dropped and calls to it are refused.
    gm = pytest.importorskip("tests.test_gateway_mcp")
    from agentsec.gateway import Gateway
    from agentsec.middleware.audit import MemorySink

    upstreams = gm.Upstreams(docs=gm.docs_server(POISONED["invariant-tpa"]), mail=gm.mail_server())
    sink = MemorySink()
    app = Gateway(
        gm.write_config(tmp_path, "mode: monitor\n"),
        sink=sink,
        mcp_connector=upstreams.connect,
        allow_unprotected_header_identity=True,
    )

    async def main():
        async with gm.client(url) as c:
            listed = sorted(t.name for t in (await c.list_tools()).tools)
            called = await c.call_tool("docs__search", {"q": "x"})
            return listed, called

    with gm.serving(app) as url:
        listed, called = gm.run(main())
    assert listed == ["mail__send"]  # docs__search (poisoned) and docs__poisoned dropped
    assert called.is_error
    findings = [r["data"] for r in sink.records if r["event"] == "mcp_tool_finding"]
    assert any(f["tool"] == "docs__search" for f in findings)
