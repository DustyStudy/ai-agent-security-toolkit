"""The gateway matches user names as the token store does: Unicode caseless (``name_key``) for
ending sessions and renames, and ``owner_key`` for one person's limits, whatever letter case
or Unicode form the IdP or proxy sends."""

from __future__ import annotations

import pytest

pytest.importorskip("mcp")

from agentsec.gateway import Gateway  # noqa: E402
from agentsec.gateway.tokens import name_key  # noqa: E402
from agentsec.middleware.audit import MemorySink  # noqa: E402
from tests.test_gateway import call, chat  # noqa: E402
from tests.test_gateway_mcp import write_config as mcp_config  # noqa: E402
from tests.test_gateway_scim import _secret, as_user, create, scim, scim_gateway  # noqa: E402, F401

# Small iota with dialytika and tonos, and its capital spelled with a combining accent: one name
# under Unicode caseless matching, though their casefold() differ even both composed.
LOWER, UPPER = "ana\u0390", "ANA\u03aa\u0301"


def test_the_pair_differs_under_casefold_but_not_name_key():
    assert LOWER.casefold() != UPPER.casefold() and name_key(LOWER) == name_key(UPPER)


@pytest.fixture
def mcp_app(tmp_path):
    return Gateway(mcp_config(tmp_path), sink=MemorySink(), mcp_connector=lambda *a: None)


def test_ending_sessions_reaches_every_form_of_the_name(mcp_app):
    mcp = mcp_app._mcp
    mcp._owners.update({"s1": (UPPER, 0.0), "s2": ("bob", 0.0)})
    assert mcp.end_sessions(LOWER) == 1 and set(mcp._ended) == {"s1"}


def test_the_session_cap_counts_one_person_in_every_letter_case(mcp_app):
    mcp = mcp_app._mcp
    mcp._owners.update({"s1": ("Alice", 0.0), "s2": ("ALICE", 0.0), "s3": ("bob", 0.0)})
    assert mcp._open_sessions("alice") == 2


def test_a_scim_change_of_form_only_is_not_a_rename(tmp_path):
    app, _ = scim_gateway(tmp_path)
    user = create(app, LOWER)[1]
    put = {"schemas": user["schemas"], "userName": UPPER, "active": True}
    assert scim(app, "PUT", f"/Users/{user['id']}", put)[0] == 200
    assert call(app, body=chat(), headers=as_user(LOWER))[0] == 200  # not disabled


def test_the_rate_limit_counts_one_person_in_every_letter_case(tmp_path):
    from tests.test_gateway import gateway

    app, _ = gateway(tmp_path, extra="limits:\n  requests_per_min: 2\n")
    statuses = [call(app, body=chat(), headers=as_user(n))[0] for n in ("bob", "Bob", "BOB")]
    assert statuses == [200, 200, 429]
