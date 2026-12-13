"""Round 30 fixes on the MCP client and the gateway's /mcp path: event-loop stalls from hostile
results and listings, the result DLP scan limit, and the findings list's growth."""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import threading
import time
from types import SimpleNamespace

import pytest

from tests.timing import BUDGET_SCALE

pytest.importorskip("mcp")
pytest.importorskip("uvicorn")  # tests.test_gateway_mcp needs it at import

from mcp import types as t  # noqa: E402

from agentsec.gateway import mcp as gwmcp  # noqa: E402
from agentsec.integrations import mcp as imcp  # noqa: E402
from agentsec.middleware.audit import AuditLogger, MemorySink  # noqa: E402
from agentsec.middleware.injection import InjectionScanner  # noqa: E402
from tests.conftest import fake_aws_key, fake_github_token  # noqa: E402
from tests.test_gateway_mcp import write_config  # noqa: E402
from tests.test_gateway_mcp_results import screened  # noqa: E402
from tests.test_mcp import POISON, FakeClient, Listing, ToolV1  # noqa: E402
from tests.test_mcp import _client as mcp_client  # noqa: E402
from tests.test_mcp import _guard as mcp_guard  # noqa: E402

PROSE = "The quick brown fox jumps over the lazy dog while the build runs on the CI server. "
DIGITS = "1234-5678-9012 "


def blocks(*parts):
    return t.CallToolResult(content=[t.TextContent(type="text", text=p) for p in parts])


def prose(n):
    return (PROSE * (n // len(PROSE) + 1))[:n]


class Ticker:
    """The longest gap between 10 ms ticks of the event loop: how long it was stalled."""

    def __init__(self):
        self.stall = 0.0

    async def run(self):
        last = time.perf_counter()
        while True:
            await asyncio.sleep(0.01)
            now = time.perf_counter()
            self.stall = max(self.stall, now - last - 0.01)
            last = now


def gateway(tmp_path, upstream, sink=None):
    cfg = write_config(tmp_path)

    @contextlib.asynccontextmanager
    async def connect(upstream_cfg, timeout, max_bytes):
        yield upstream

    gw = gwmcp.McpGateway(
        cfg, AuditLogger(sink or MemorySink()), InjectionScanner(), connector=connect
    )
    gp = dataclasses.replace(cfg.policies.groups[0], mcp=("docs",))
    caller = gwmcp.Caller("alice", ("eng",), cfg.policies, gp, "req")
    ctx = SimpleNamespace(request=SimpleNamespace(scope={gwmcp.SCOPE_KEY: caller, "headers": []}))
    return gw, ctx


class Up:
    def __init__(self, result=None, pages=None):
        self.result, self.pages = result, pages

    async def list_tools(self, cursor=None, **kwargs):
        if self.pages is not None:
            return self.pages(int(cursor or 0))
        tool = t.Tool(name="search", description="Search the docs", input_schema={"type": "object"})
        return t.ListToolsResult(tools=[tool])

    async def call_tool(self, name, arguments, **kwargs):
        return self.result


def call_with_ticker(tmp_path, result):
    sink = MemorySink()
    gw, ctx = gateway(tmp_path, Up(result), sink)
    ticker = Ticker()

    async def main():
        task = asyncio.create_task(ticker.run())
        await asyncio.sleep(0.02)
        await gw._list_tools(ctx, None)
        out = await gw._call_tool(ctx, SimpleNamespace(name="docs__search", arguments={"q": "x"}))
        await asyncio.sleep(0.05)  # let the ticker see the last gap
        task.cancel()
        return out

    out = asyncio.run(main())
    return out, sink.records, ticker.stall


# ---------------------------------------------- [6] a hostile result stalls the event loop
@pytest.mark.parametrize(
    "result",
    [
        blocks(*[DIGITS * (500_000 // len(DIGITS))] * 2),  # a few large blocks
        blocks(*[prose(4000)] * 300),  # many mid-sized blocks
        blocks(*[prose(2000)] * 2000),  # over MAX_BLOCKS
    ],
    ids=["2x500KB", "300x4KB", "2000x2KB"],
)
def test_a_large_tool_result_does_not_stall_the_event_loop(tmp_path, result):
    out, records, stall = call_with_ticker(tmp_path, result)
    assert out.is_error  # withheld: too large or too many blocks
    assert stall < 1.0 * BUDGET_SCALE, f"event loop stalled {stall:.1f}s"
    (audit,) = [r["data"] for r in records if r["event"] == "tool_result"]
    assert audit["result"]["unaudited"] == "tool result over the audit limit"


def test_a_result_under_the_limits_is_audited_off_the_event_loop(tmp_path):
    out, records, stall = call_with_ticker(tmp_path, blocks(DIGITS * (195_000 // len(DIGITS))))
    assert stall < 1.0 * BUDGET_SCALE, f"event loop stalled {stall:.1f}s"
    (audit,) = [r["data"] for r in records if r["event"] == "tool_result"]
    assert "unaudited" not in str(audit["result"])


def _threads_of_audit(monkeypatch, result, **kwargs):
    """The threads _audit_view and the tool_result record ran on, for one call_tool."""
    seen = {}
    real_view = imcp._audit_view

    def view(*a, **k):
        seen["view"] = threading.current_thread()
        return real_view(*a, **k)

    monkeypatch.setattr(imcp, "_audit_view", view)

    class Sink(MemorySink):
        def write(self, record):
            if record["event"] == "tool_result":
                seen["record"] = threading.current_thread()
            super().write(record)

    sink = Sink()
    guard = mcp_guard()[0]
    guard.audit = AuditLogger(sink)
    fake = FakeClient(Listing([ToolV1("search", "Find")]))
    fake.call_tool = _returns(result)
    client = imcp.GuardedMCPClient(fake, guard, **kwargs)

    async def main():
        await client.list_tools()
        await client.call_tool("search", {"q": "x"})
        return threading.current_thread()

    loop_thread = asyncio.run(main())
    return seen, loop_thread, sink


def _returns(result):
    async def call_tool(name, arguments=None, **kwargs):
        return result

    return call_tool


def test_the_audit_copy_and_record_are_built_off_the_event_loop(monkeypatch):
    seen, loop_thread, _ = _threads_of_audit(monkeypatch, blocks("a", "b"))
    assert seen["view"] is not loop_thread
    assert seen["record"] is not loop_thread


@pytest.mark.parametrize(
    "result",
    [
        blocks(*["x"] * (gwmcp.MAX_BLOCKS + 1)),
        blocks("a", "b" * 300_000),
        # the attacker's variants: the size hidden where the text blocks are not
        t.CallToolResult(
            content=[t.TextContent(type="text", text="ok")],
            structured_content={"rows": ["x" * 1000] * 300},
        ),
        t.CallToolResult(
            content=[
                t.TextContent(type="text", text="ok"),
                t.ImageContent(type="image", data="aGk=" * 80_000, mime_type="image/png"),
            ]
        ),
        t.CallToolResult(content=[t.TextContent(type="text", text="ok")], _meta={"k" * 300_000: 1}),
    ],
    ids=["blocks", "text", "structured", "image", "meta-key"],
)
def test_a_result_over_the_limits_is_never_redacted_for_the_record(monkeypatch, result):
    seen, _, sink = _threads_of_audit(monkeypatch, result)
    assert "view" not in seen  # the costly copy was not built
    (record,) = [r["data"] for r in sink.records if r["event"] == "tool_result"]
    assert record["result"]["unaudited"] == "tool result over the audit limit"


def test_a_secret_in_a_small_result_is_still_redacted_in_the_record(monkeypatch):
    key = fake_aws_key()
    _, _, sink = _threads_of_audit(monkeypatch, blocks("key is ", key))
    (record,) = [r for r in sink.records if r["event"] == "tool_result"]
    assert key not in str(record)


# --------------------------------------------- [7] a hostile listing stalls the event loop
def test_a_listing_of_oversized_tools_does_not_stall_the_event_loop(tmp_path):
    desc = "word " * 9800

    def pages(p):
        tools = [
            t.Tool(name=f"t{p}_{i}", description=desc, input_schema={"type": "object"})
            for i in range(100)
        ]
        return t.ListToolsResult(tools=tools, next_cursor=str(p + 1) if p < 1 else None)

    gw, ctx = gateway(tmp_path, Up(pages=pages))
    ticker = Ticker()

    async def main():
        task = asyncio.create_task(ticker.run())
        await asyncio.sleep(0.02)
        out = await gw._list_tools(ctx, None)
        await asyncio.sleep(0.05)  # let the ticker see the last gap
        task.cancel()
        return out

    assert asyncio.run(main()).tools == []
    assert ticker.stall < 1.0 * BUDGET_SCALE, f"event loop stalled {ticker.stall:.1f}s"


class CountingScanner(InjectionScanner):
    def __init__(self):
        super().__init__()
        self.scanned = 0

    def scan(self, text):
        self.scanned += 1
        return super().scan(text)


@pytest.mark.parametrize(
    "tool",
    [
        ToolV1("big", "word " * 9800),  # description over max_description_chars
        ToolV1("huge", "x", inputSchema={"type": "object", "enum": ["y" * 60_000]}),
        # an injection does not survive by also being oversized
        ToolV1("both", POISON + " pad" * 5000),
    ],
    ids=["description", "definition", "poisoned"],
)
def test_an_oversized_definition_is_refused_without_being_scanned(tool):
    scanner = CountingScanner()
    found = imcp.scan_tool_definitions([tool], scanner)
    assert scanner.scanned == 0
    assert {f.kind for f in found} == {"oversized"}
    client, _ = mcp_client(Listing([tool]), guard=mcp_guard(**{tool.name: {}})[0])
    assert asyncio.run(client.list_tools()).tools == []


def test_a_normal_definition_is_still_scanned_and_off_the_event_loop(monkeypatch):
    threads = []
    real = imcp.scan_tool_definitions

    def spy(*a, **k):
        threads.append(threading.current_thread())
        return real(*a, **k)

    monkeypatch.setattr(imcp, "scan_tool_definitions", spy)
    client, _ = mcp_client(Listing([ToolV1("search", f"Find. {POISON}")]))

    async def main():
        return await client.list_tools(), threading.current_thread()

    listing, loop_thread = asyncio.run(main())
    assert listing.tools == [] and {f.kind for f in client.findings} == {"injection"}
    assert threads and threads[0] is not loop_thread


# ----------------------------------------------- [8] the scan limit applied to three copies
@pytest.mark.parametrize("n", [68_000, 120_000, 190_000])
def test_a_benign_result_under_the_scan_limit_is_delivered(tmp_path, n):
    out, record = screened(tmp_path, blocks(prose(n)))
    assert not out.is_error, record["reasons"]
    assert record["withheld"] is False and record["validators"] == []


def test_a_secret_in_a_large_result_is_still_redacted(tmp_path):
    key = fake_aws_key()
    out, record = screened(tmp_path, blocks(prose(80_000) + " key " + key + " " + prose(80_000)))
    assert key not in out.model_dump_json()
    assert "secret_leak" in record["validators"]


def test_a_secret_split_across_blocks_of_a_large_result_is_withheld(tmp_path):
    token = fake_github_token()
    head, tail = prose(80_000) + " token " + token[:20], token[20:] + " " + prose(80_000)
    out, record = screened(tmp_path, blocks(head, tail))
    assert out.is_error and record["withheld"] is True
    assert token[20:] not in out.model_dump_json()


def test_a_result_whose_json_is_over_the_limit_is_too_large_not_a_secret(tmp_path):
    # Under the limit as text, over it as JSON (every quote is escaped): no secret is claimed.
    out, record = screened(tmp_path, blocks('"' * 150_000))
    assert out.is_error
    assert record["reasons"] == ["result too large to scan"] and record["validators"] == []


def test_a_result_over_the_scan_limit_is_still_withheld(tmp_path):
    out, record = screened(tmp_path, blocks(prose(210_000)))
    assert out.is_error and "result too large to scan" in record["reasons"]


# --------------------------------------------------- [9] client.findings grows without end
def test_findings_are_bounded_on_a_long_lived_client():
    tools = [ToolV1(f"t{i}", "Find") for i in range(700)]
    client, _ = mcp_client(Listing(tools), pins=imcp.ToolPins(), pin_new=False)
    for _ in range(3):
        asyncio.run(client.list_tools())
    assert len(client.findings) == imcp.MAX_FINDINGS
    assert client.findings[-1] == imcp.ToolFinding("t699", "new", "no pin recorded")


def test_findings_still_record_a_listing_under_the_bound():
    client, _ = mcp_client(Listing([ToolV1("search", f"Find. {POISON}")]))
    asyncio.run(client.list_tools())
    asyncio.run(client.list_tools())
    assert [f.kind for f in client.findings] == ["injection", "injection"]
