"""PDP and gateway fixes, Dec 27 round 2: the Envoy body is parsed after the quota and in its turn
(I1), value labels at the PDP (I2), and the gateway's lock on its audit file (I3)."""

from __future__ import annotations

import json

import pytest

pytest.importorskip("cryptography")

from agentsec.pdp import server as server_mod  # noqa: E402
from agentsec.state import StateError  # noqa: E402
from tests.test_l5_pdp import req, rpc  # noqa: E402
from tests.test_secfix_dec27_I import LISTING, MCP, _as, serve, steady_minute  # noqa: E402, F401


# -- I1 ----------------------------------------------------------------------------------------
def _parsed(srv, monkeypatch) -> list[str | None]:
    """Gets, for each JSON object the server reads, whose turn it was read in."""
    seen: list[str | None] = []
    real = server_mod._unique_keys

    def spy(pairs):
        seen.append(getattr(srv.heavy._here, "caller", None))
        return real(pairs)

    monkeypatch.setattr(server_mod, "_unique_keys", spy)
    return seen


def _code(answer) -> tuple[int, str]:
    status, _, raw = answer
    return status, json.loads(raw)["reason_code"]


def test_a_client_over_its_quota_gets_no_body_parsed(
    serve,  # noqa: F811
    steady_minute,  # noqa: F811
    monkeypatch,
):
    srv = serve(requests_per_minute=1)
    seen = _parsed(srv, monkeypatch)
    flood = b"[" + b",".join([b"{}"] * 2000) + b"]"
    assert _code(req(srv, "POST", MCP, raw=flood, headers=_as("mallory")))[0] == 200
    assert seen and set(seen) == {"ci\0mallory"}  # in the client's own turn for large checks
    seen.clear()
    for body in (flood, b"[{}]", b"not json"):
        answer = req(srv, "POST", MCP, raw=body, headers=_as("mallory"))
        assert _code(answer) == (429, "pdp.rate_limited")
    assert not seen
    assert req(srv, "POST", MCP, LISTING, _as("alice"))[0] == 200


def test_a_client_waits_for_its_turn_before_the_parse(serve, monkeypatch):  # noqa: F811
    monkeypatch.setattr(server_mod, "HEAVY_WAIT_S", 0.05)
    srv = serve()
    seen = _parsed(srv, monkeypatch)
    body = json.dumps({**LISTING, "params": {"pad": "x" * 3000}}).encode()
    with srv.heavy.slot("ci\0mallory", len(body)):
        assert req(srv, "POST", MCP, raw=body, headers=_as("mallory"))[0] == 429
        assert not seen
        assert req(srv, "POST", MCP, raw=body, headers=_as("alice"))[0] == 200
    assert req(srv, "POST", MCP, raw=body, headers=_as("mallory"))[0] == 200


def test_what_a_refused_request_costs_and_that_it_gives_its_place_back(
    serve,  # noqa: F811
    steady_minute,  # noqa: F811
):
    srv = serve(requests_per_minute=4, caller_concurrent=1)
    # Refused on its headers: free. Refused for what the body says: one check, and always a 403.
    for more in ({"Content-Type": "text/plain"}, {"Content-Encoding": "br"}):
        assert req(srv, "POST", MCP, LISTING, _as("a") | more)[0] == 403
    assert _code(req(srv, "POST", MCP, raw=b"{", headers=_as("a"))) == (403, "pdp.bad_request")
    twice = b'{"method":"tools/list","method":"tools/call"}'
    assert _code(req(srv, "POST", MCP, raw=twice, headers=_as("a"))) == (403, "pdp.bad_request")
    batch = [rpc("lookup", id_=i) for i in range(3)]
    assert _code(req(srv, "POST", MCP, batch, _as("a"))) == (429, "pdp.rate_limited")  # 2 + 3
    assert req(srv, "POST", MCP, batch, _as("b"))[0] == 200


def test_a_store_that_fails_between_the_two_charges_is_a_403(serve, monkeypatch):  # noqa: F811
    srv = serve(requests_per_minute=9)

    def down(*_args):
        raise StateError("store is down")

    real = srv.charge
    monkeypatch.setattr(srv, "charge", lambda *a: down() if len(a) == 3 else real(*a))
    batch = [rpc("lookup", id_=i) for i in range(3)]
    assert _code(req(srv, "POST", MCP, batch, _as("a"))) == (403, "pdp.unavailable")
