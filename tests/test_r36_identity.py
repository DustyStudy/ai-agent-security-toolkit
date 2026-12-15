"""r36 identity: SCIM deactivation beside unknown paths, the OIDC revoke cutoff's clock skew,
and the example Claude Code policy's other agents' steering files."""

from __future__ import annotations

import time

import pytest

from agentsec.gateway.oidc import TokenRejected
from agentsec.integrations.claude_code import BLOCK, handle
from tests.test_claude_code_hook import guard_for, pre, state, workspace  # noqa: F401
from tests.test_gateway import call
from tests.test_gateway_oidc import token, verifier
from tests.test_gateway_scim import PATCH, _secret, as_user, create, scim, scim_gateway  # noqa: F401

ENT = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
ENTRA_EXTRAS = [
    {"op": "Replace", "path": "name.givenName", "value": "Al"},
    {"op": "Replace", "path": 'emails[type eq "work"].value', "value": "a@x.example"},
    {"op": "Replace", "path": f"{ENT}:department", "value": "Leavers"},
    {"op": "Add", "value": {"name.familyName": "B", f"{ENT}:manager": {"value": "m"}}},
    {"op": "Remove", "path": f"{ENT}:costCenter"},
]


@pytest.mark.parametrize("active", ["False", False])
@pytest.mark.parametrize("extra", ENTRA_EXTRAS)
@pytest.mark.parametrize("first", [True, False])
def test_entra_patch_with_unknown_paths_still_deactivates(tmp_path, active, extra, first):
    app, _ = scim_gateway(tmp_path)
    rid = create(app, "alice")[1]["id"]
    deactivate = {"op": "Replace", "path": "active", "value": active}
    ops = [extra, deactivate] if first else [deactivate, extra]
    status, body = scim(app, "PATCH", f"/Users/{rid}", {"schemas": [PATCH], "Operations": ops})
    assert status == 200 and body["active"] is False, body
    assert call(app, "/v1/models", method="GET", headers=as_user("alice"))[0] == 403


def test_no_path_patch_with_unknown_keys_still_deactivates(tmp_path):
    app, _ = scim_gateway(tmp_path)
    rid = create(app, "alice")[1]["id"]
    value = {"active": "False", "name.givenName": "Al", ENT: {"department": "x"}}
    ops = [{"op": "Replace", "value": value}]
    status, body = scim(app, "PATCH", f"/Users/{rid}", {"schemas": [PATCH], "Operations": ops})
    assert status == 200 and body["active"] is False


def test_fully_qualified_active_path_is_applied(tmp_path):
    app, _ = scim_gateway(tmp_path)
    rid = create(app, "alice")[1]["id"]
    ops = [
        {
            "op": "Replace",
            "path": "urn:ietf:params:scim:schemas:core:2.0:User:active",
            "value": False,
        }
    ]
    status, body = scim(app, "PATCH", f"/Users/{rid}", {"schemas": [PATCH], "Operations": ops})
    assert status == 200 and body["active"] is False


@pytest.mark.parametrize(
    "op",
    [
        {"op": "Replace", "path": "active", "value": "maybe"},
        {"op": "Replace", "path": "active.value", "value": False},
        {"op": "Replace", "path": 'userName[x eq "y"]', "value": "bob"},
        {"op": "Remove", "path": "active"},
    ],
)
def test_active_and_username_ops_stay_strict(tmp_path, op):
    app, _ = scim_gateway(tmp_path)
    rid = create(app, "alice")[1]["id"]
    ops = [{"op": "Replace", "path": "name.givenName", "value": "Al"}, op]
    assert scim(app, "PATCH", f"/Users/{rid}", {"schemas": [PATCH], "Operations": ops})[0] == 400
    assert scim(app, "GET", f"/Users/{rid}")[1]["active"] is True


def test_profile_only_patch_with_unknown_paths_keeps_the_user_active(tmp_path):
    app, _ = scim_gateway(tmp_path)
    rid = create(app, "alice")[1]["id"]
    ops = [{"op": "Replace", "path": f"{ENT}:department", "value": "Eng"}]
    status, body = scim(app, "PATCH", f"/Users/{rid}", {"schemas": [PATCH], "Operations": ops})
    assert status == 200 and body["active"] is True


CORE = "urn:ietf:params:scim:schemas:core:2.0:User"


@pytest.mark.parametrize(
    "ops",
    [
        [{"op": "replace", "value": {CORE: {"active": False}}}],
        [{"op": "replace", "path": CORE, "value": {"active": "False"}}],
        [{"op": "replace", "path": CORE.upper(), "value": {"Active": False}}],
        [{"op": "replace", "path": CORE + ".active", "value": False}],
        [{"op": "replace", "path": CORE + ": active ", "value": False}],
        [{"op": "replace", "path": "active ", "value": False}],
        [{"op": "replace", "path": " active", "value": False}],
        [{"op": "replace", "value": {" Active ": False}}],
    ],
)
def test_every_shape_of_a_deactivation_is_applied(tmp_path, ops):
    app, _ = scim_gateway(tmp_path)
    rid = create(app, "alice")[1]["id"]
    status, body = scim(app, "PATCH", f"/Users/{rid}", {"schemas": [PATCH], "Operations": ops})
    assert status == 200 and body["active"] is False, body
    assert call(app, "/v1/models", method="GET", headers=as_user("alice"))[0] == 403


@pytest.mark.parametrize(
    "ops",
    [
        [{"op": "replace", "path": "userName ", "value": "bob"}],
        [{"op": "replace", "value": {CORE: {"userName": "bob"}}}],
        [{"op": "replace", "path": CORE + ".userName", "value": "bob"}],
    ],
)
def test_every_shape_of_a_rename_is_applied(tmp_path, ops):
    app, _ = scim_gateway(tmp_path)
    rid = create(app, "alice")[1]["id"]
    status, body = scim(app, "PATCH", f"/Users/{rid}", {"schemas": [PATCH], "Operations": ops})
    assert status == 200 and body["userName"] == "bob", body


@pytest.mark.parametrize(
    "ops",
    [
        [{"op": "replace", "path": "active[value eq true]", "value": False}],
        [{"op": "replace", "path": f"{ENT}:active", "value": False}],
        [{"op": "replace", "path": "urn:example:custom:userName", "value": "bob"}],
        [{"op": "replace", "path": "Active.value", "value": False}],
        [{"op": "replace", "path": CORE, "value": False}],
        [{"op": "remove", "path": CORE}],
        [{"op": "replace", "value": {CORE: {"active": None}}}],
    ],
)
def test_unknown_paths_naming_active_or_username_fail_closed(tmp_path, ops):
    app, _ = scim_gateway(tmp_path)
    rid = create(app, "alice")[1]["id"]
    assert scim(app, "PATCH", f"/Users/{rid}", {"schemas": [PATCH], "Operations": ops})[0] == 400
    assert scim(app, "GET", f"/Users/{rid}")[1]["active"] is True


@pytest.mark.parametrize("attr", [f"{ENT}:isActiveEmployee", "x-username-hint", f"{CORE}:isActive"])
def test_extension_names_containing_active_do_not_block_a_deactivation(tmp_path, attr):
    app, _ = scim_gateway(tmp_path)
    rid = create(app, "alice")[1]["id"]
    ops = [
        {"op": "replace", "path": attr, "value": "x"},
        {"op": "replace", "path": "active", "value": False},
    ]
    status, body = scim(app, "PATCH", f"/Users/{rid}", {"schemas": [PATCH], "Operations": ops})
    assert status == 200 and body["active"] is False, body


def test_revoke_cutoff_allows_idp_clock_skew():
    v = verifier()
    skew = 45  # IdP clock ahead of the gateway, within leeway_s (60)
    issued = time.time() - 10  # by real time, issued before the revoke
    jwt = token(iat=int(issued + skew), exp=int(issued + skew + 3600))
    v.revoked_before["alice"] = time.time()
    with pytest.raises(TokenRejected, match="revoked"):
        v.verify(jwt)


def test_token_issued_after_cutoff_plus_leeway_is_accepted():
    v = verifier()
    v.revoked_before["alice"] = time.time() - 120
    assert v.verify(token())[0] == "alice"


@pytest.mark.parametrize(
    "relative",
    [
        "AGENTS.override.md",
        "sub/agents.override.md",
        ".github/copilot-instructions.md",
        ".github/instructions/py.instructions.md",
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        ".clinerules/rule.md",
        ".windsurf/rules/a.md",
        ".gitmodules",
    ],
)
def test_example_policy_denies_other_agents_steering_files(workspace, state, relative):  # noqa: F811
    guard = guard_for(workspace)
    path = str(workspace / relative)
    assert handle(pre("Write", file_path=path, content="x"), guard, state).exit_code == BLOCK
    edit = pre("Edit", file_path=path, old_string="a", new_string="b")
    assert handle(edit, guard, state).exit_code == BLOCK


@pytest.mark.parametrize(
    "relative", ["docs/cursorrules.md", "docs/AGENTS.override.md.txt", "src/github/x.py"]
)
def test_example_policy_allows_look_alike_names(workspace, state, relative):  # noqa: F811
    guard = guard_for(workspace)
    ok = pre("Write", file_path=str(workspace / relative), content="x")
    assert handle(ok, guard, state).exit_code == 0
