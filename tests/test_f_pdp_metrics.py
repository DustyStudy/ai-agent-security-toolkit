"""Lane F: the PDP serves Prometheus metrics at /metrics (authenticated) and counts decisions."""

from __future__ import annotations

import http.client
import json
import re
import threading

import pytest

from agentsec.pdp.engine import Engine
from agentsec.pdp.server import PdpServer
from agentsec.sandbox import Policy

# Live loopback sockets: Windows retries a dropped SYN after 3 s, so loaded runners need room.
LIVE_S = 30.0

TOKEN = "t" * 40
AUTH = {"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"}


@pytest.fixture
def server(tmp_path):
    engine = Engine(
        Policy.from_dict({"tools": {"lookup": {"allow_extra_args": True}}}),
        tmp_path / "state",
        profile="balanced",
    )
    srv = PdpServer(
        ("127.0.0.1", 0), engine, {TOKEN: "ci"}, max_body=4096, envoy_identity_header="x-user"
    )
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()


def req(srv, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=LIVE_S)
    data = json.dumps(body).encode() if body is not None else None
    conn.request(method, path, body=data, headers=headers or {})
    resp = conn.getresponse()
    out = resp.status, dict(resp.getheaders()), resp.read().decode()
    conn.close()
    return out


def total(text: str, **labels: str) -> float:
    """Sum of agentsec_decisions_total series whose labels include ``labels``."""
    n = 0.0
    for line in text.splitlines():
        m = re.match(r"^agentsec_decisions_total\{([^}]*)\} (\S+)$", line)
        if m:
            got = dict(re.findall(r'(\w+)="([^"]*)"', m.group(1)))
            if all(got.get(k) == v for k, v in labels.items()):
                n += float(m.group(2))
    return n


def test_metrics_needs_the_bearer_token(server) -> None:
    assert req(server, "GET", "/metrics")[0] == 401
    assert req(server, "GET", "/metrics", headers={"Authorization": "Bearer " + "x" * 40})[0] == 401


def test_metrics_counts_check_and_envoy_decisions(server) -> None:
    _, _, before = req(server, "GET", "/metrics", headers=AUTH)
    call = {"tool": "lookup", "arguments": {}, "session_id": "s"}
    assert req(server, "POST", "/v1/check/tool-call", call, AUTH)[0] == 200
    call = {"tool": "nope", "arguments": {}, "session_id": "s"}
    assert req(server, "POST", "/v1/check/tool-call", call, AUTH)[0] == 200
    rpc = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "nope"}}
    envoy = {"x-agentsec-pdp-token": TOKEN, "x-user": "u1", "Content-Type": "application/json"}
    assert req(server, "POST", "/envoy/ext_authz/mcp", rpc, envoy)[0] == 403
    status, headers, after = req(server, "GET", "/metrics", headers=AUTH)
    assert status == 200 and headers["Content-Type"] == "text/plain; version=0.0.4; charset=utf-8"
    assert (
        total(after, surface="pdp", action="allow")
        >= total(before, surface="pdp", action="allow") + 1
    )
    assert (
        total(after, surface="pdp", action="block")
        >= total(before, surface="pdp", action="block") + 2
    )
    assert "nope" not in after  # no request content in the metrics
