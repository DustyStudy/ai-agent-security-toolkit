"""docs/EMERGENCY_STOP.md: each stop it describes reaches a user who is already connected."""

from __future__ import annotations

import textwrap
from datetime import UTC, datetime, timedelta

import pytest

pytest.importorskip("mcp")
pytest.importorskip("uvicorn")
pytest.importorskip("cryptography")
httpx2 = pytest.importorskip("httpx2")

from agentsec.gateway import Gateway, load_config  # noqa: E402
from agentsec.gateway.bundle import sign_bundle  # noqa: E402
from agentsec.middleware.audit import MemorySink  # noqa: E402
from tests.test_gateway_bundle import KEY, pem, pub_pem  # noqa: E402
from tests.test_gateway_mcp import (  # noqa: E402
    Upstreams,
    client,
    docs_server,
    headers,
    mail_server,
    run,
    serving,
    text,
)

POLICY = """
version: 2
taint: {enabled: false}
tools:
  docs__search: {args: {q: {type: string}}}
"""
SEND = "  mail__send: {side_effects: true, args: {to: {type: string}}}\n"
STOPPED = (
    "  - {group: agentsec-stopped, tools: policies/none.yaml, models: [], mcp: [], mode: enforce}\n"
)


def publish(root, revision, *, tools=SEND, mcp="[docs, mail]", first=""):
    (root / "policies").mkdir(parents=True, exist_ok=True)
    (root / "policies" / "all.yaml").write_text(POLICY + tools)
    (root / "policies" / "none.yaml").write_text("version: 2\ntools: {}\n")
    expires = (datetime.now(UTC) + timedelta(days=1)).isoformat()
    (root / "manifest.yaml").write_text(
        f"revision: {revision}\nexpires: '{expires}'\ngroup_policies:\n{first}"
        f"  - {{group: '*', tools: policies/all.yaml, mcp: {mcp}}}\n"
    )
    sign_bundle(root, pem(KEY))


@pytest.mark.parametrize(
    ("stop", "alice_sends", "bob_sends"),
    [
        ({"tools": ""}, False, False),  # one tool, for everyone
        ({"mcp": "[docs]"}, False, False),  # one MCP server
        ({"first": STOPPED}, False, True),  # one user or group
        ({}, True, True),  # the control: a new revision alone stops nothing
    ],
)
def test_a_new_bundle_stops_a_connected_user(tmp_path, stop, alice_sends, bob_sends):
    root = tmp_path / "bundle"
    publish(root, 1)
    (tmp_path / "signing.pub").write_bytes(pub_pem(KEY))
    (tmp_path / "gateway.yaml").write_text(
        textwrap.dedent(
            """
            identity: {mode: header}
            bundle: {dir: bundle, public_key_file: signing.pub}
            upstreams: {local: {url: "http://127.0.0.1:1/v1", model: m}}
            mcp_upstreams:
              docs: {url: "https://docs.internal/mcp"}
              mail: {url: "https://mail.internal/mcp"}
            audit: {file: audit.jsonl}
            """
        )
    )
    now, sink = [0.0], MemorySink()
    ups = Upstreams(docs=docs_server(), mail=mail_server())
    app = Gateway(
        load_config(tmp_path / "gateway.yaml"),
        sink=sink,
        mcp_connector=ups.connect,
        allow_unprotected_header_identity=True,
    )
    app._reload_clock = lambda: now[0]
    app._next_reload = 10.0
    people = {"alice": "staff,agentsec-stopped", "bob": "staff"}

    async def main(url):
        sent, models = {}, {}
        async with (
            client(url, "alice", people["alice"]) as alice,
            client(url, "bob", people["bob"]) as bob,
        ):
            for c in (alice, bob):
                await c.list_tools()
                assert text(await c.call_tool("mail__send", {"to": "first"})) == "sent"
            publish(root, 2, **stop)
            now[0] += 10
            for who, c in (("alice", alice), ("bob", bob)):
                sent[who] = not (await c.call_tool("mail__send", {"to": who})).is_error
            async with httpx2.AsyncClient() as http:
                for who, groups in people.items():
                    r = await http.get(
                        url.replace("/mcp", "/v1/models"), headers=headers(who, groups)
                    )
                    models[who] = len(r.json()["data"])
        return sent, models

    with serving(app) as url:
        sent, models = run(main(url))
    assert sent == {"alice": alice_sends, "bob": bob_sends}
    assert ups.servers["mail"].sent[2:] == [w for w, ok in sent.items() if ok]
    assert models == {"alice": 0 if "first" in stop else 1, "bob": 1}
    (loaded,) = [r for r in sink.records if r["event"] == "gateway_bundle_loaded"]
    assert loaded["data"]["policy_rev"].startswith("bundle:2:")
