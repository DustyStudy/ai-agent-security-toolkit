"""A rename's effects run before the directory commits it, so a failure there is retried."""

from __future__ import annotations

import pytest

from agentsec.gateway.scim import PATCH_SCHEMA, USER_SCHEMA, ScimDirectory

BASE = "https://gw/scim/v2"


def directory(tmp_path):
    d = ScimDirectory(tmp_path / "scim.db")
    doc, _name, _active = d.create(
        {"schemas": [USER_SCHEMA], "userName": "alice@corp.example", "active": True}, BASE
    )
    return d, doc["id"]


def rename(to):
    return {
        "schemas": [PATCH_SCHEMA],
        "Operations": [{"op": "replace", "path": "userName", "value": to}],
    }


@pytest.mark.parametrize("method", ["patch", "replace"])
def test_a_failing_rename_hook_leaves_the_old_name_so_the_retry_renames_again(tmp_path, method):
    d, rid = directory(tmp_path)
    body = (
        rename("alice.smith@corp.example")
        if method == "patch"
        else {"schemas": [USER_SCHEMA], "userName": "alice.smith@corp.example", "active": True}
    )

    def busy(old, new):
        raise TimeoutError("token store busy")

    with pytest.raises(TimeoutError):
        getattr(d, method)(rid, body, BASE, on_rename=busy)
    assert d.get(rid, BASE)["userName"] == "alice@corp.example"  # rolled back

    seen = []
    _doc, name, _a, before, _w = getattr(d, method)(
        rid, body, BASE, on_rename=lambda o, n: seen.append((o, n))
    )
    assert (before, name) == ("alice@corp.example", "alice.smith@corp.example")
    assert seen == [("alice@corp.example", "alice.smith@corp.example")]
    assert d.get(rid, BASE)["userName"] == "alice.smith@corp.example"


def test_the_hook_does_not_run_without_a_rename(tmp_path):
    d, rid = directory(tmp_path)
    seen = []
    hook = lambda o, n: seen.append((o, n))  # noqa: E731
    d.patch(rid, rename("Alice@Corp.Example"), BASE, on_rename=hook)  # letter case only
    d.patch(
        rid,
        {
            "schemas": [PATCH_SCHEMA],
            "Operations": [{"op": "replace", "path": "active", "value": False}],
        },
        BASE,
        on_rename=hook,
    )
    assert seen == []
