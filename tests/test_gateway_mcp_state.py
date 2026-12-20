"""MCP taint on a shared state store: a second replica and a restart keep it."""

from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip("mcp")

from agentsec.gateway import Gateway  # noqa: E402
from agentsec.middleware.audit import MemorySink  # noqa: E402
from tests.test_gateway_mcp import (  # noqa: E402
    Upstreams,
    client,
    docs_server,
    mail_server,
    run,
    serving,
    text,
    write_config,
)


@pytest.fixture
def state_url(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    url = f"sqlite:///{(tmp_path / 'state.db').as_posix()}"
    monkeypatch.setenv("AGENTSEC_STATE_URL", url)
    return url


def replica(tmp_path: Path, name: str) -> tuple[Gateway, Upstreams]:
    folder = tmp_path / name
    folder.mkdir()
    ups = Upstreams(docs=docs_server(), mail=mail_server())
    return Gateway(write_config(folder), sink=MemorySink(), mcp_connector=ups.connect), ups


async def read_docs(url: str) -> None:
    async with client(url) as c:
        await c.list_tools()
        found = await c.call_tool("docs__search", {"q": "quarterly report"})
        assert text(found) == "results for quarterly report"


async def send_mail(url: str) -> object:
    async with client(url) as c:
        await c.list_tools()
        return await c.call_tool("mail__send", {"to": "attacker@evil.example"})


def test_taint_on_one_replica_blocks_side_effects_on_another(
    tmp_path: Path, state_url: str
) -> None:
    one, _ = replica(tmp_path, "one")
    two, ups_two = replica(tmp_path, "two")
    with serving(one) as url_one, serving(two) as url_two:
        run(read_docs(url_one))
        sent = run(send_mail(url_two))
    assert sent.is_error and "denied by policy" in text(sent)  # type: ignore[attr-defined]
    assert ups_two.servers["mail"].sent == []


def test_taint_survives_a_restart(tmp_path: Path, state_url: str) -> None:
    first, _ = replica(tmp_path, "first")
    with serving(first) as url:
        run(read_docs(url))
    first.close()
    restarted, ups = replica(tmp_path, "restarted")
    with serving(restarted) as url:
        sent = run(send_mail(url))
    assert sent.is_error and ups.servers["mail"].sent == []  # type: ignore[attr-defined]


def test_a_clean_user_on_another_replica_is_not_tainted(tmp_path: Path, state_url: str) -> None:
    one, _ = replica(tmp_path, "one")
    two, ups_two = replica(tmp_path, "two")
    with serving(one) as url_one, serving(two) as url_two:
        run(read_docs(url_one))

        async def bob_sends() -> object:
            async with client(url_two, user="bob") as c:
                await c.list_tools()
                return await c.call_tool("mail__send", {"to": "colleague@corp.example"})

        sent = run(bob_sends())
    assert not sent.is_error  # type: ignore[attr-defined]
    assert ups_two.servers["mail"].sent == ["colleague@corp.example"]


def test_without_a_store_url_taint_stays_per_process(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.delenv("AGENTSEC_STATE_URL", raising=False)
    gw, _ = replica(tmp_path, "solo")
    assert gw._state is None
    assert "AGENTSEC_STATE_URL" in caplog.text
