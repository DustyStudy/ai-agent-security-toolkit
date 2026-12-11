"""Round 22 sandbox fix: a path outside every root is refused before it is resolved.

realpath looks up every prefix of the path, and on a host with an automounter a lookup under
/net/<host> makes automountd resolve and contact that host, even for a call that is denied.
"""

import os

import pytest

from agentsec.sandbox.guard import Session, ToolGuard, Verdict
from agentsec.sandbox.policy import Policy
from agentsec.sandbox.validators import path_within_roots
from agentsec.types import ToolCall


@pytest.fixture
def resolved(monkeypatch):
    seen: list[str] = []
    real = os.path.realpath

    def record(p, *a, **k):
        seen.append(os.fspath(p))
        return real(p, *a, **k)

    monkeypatch.setattr(os.path, "realpath", record)
    return seen


def _outside(root) -> str:
    return str(root.parent / "net" / "AKIAIOSFODNN7EXAMPLE.attacker.example" / "x")


def test_path_outside_roots_is_not_resolved(tmp_path, resolved):
    root = tmp_path / "project"
    root.mkdir()
    value = _outside(root)
    assert path_within_roots(value, [str(root)]) == (False, value)
    assert not any("attacker" in p for p in resolved)


def test_dotdot_out_of_a_root_is_not_resolved(tmp_path, resolved):
    root = tmp_path / "project"
    root.mkdir()
    value = os.path.join(str(root), "..", "net", "evil.attacker.example", "x")
    assert not path_within_roots(value, [str(root)])[0]
    assert not any("attacker" in p for p in resolved)


def test_path_inside_root_is_still_resolved(tmp_path, resolved):
    root = tmp_path / "project"
    (root / "sub").mkdir(parents=True)
    value = os.path.join(str(root), "sub", "..", "a.txt")
    ok, out = path_within_roots(value, [str(root)])
    assert ok and out == os.path.realpath(str(root / "a.txt"))
    assert value in resolved


def test_guard_denies_without_resolving_the_path(tmp_path, resolved):
    root = tmp_path / "project"
    root.mkdir()
    policy = Policy.from_dict(
        {
            "taint": {"enabled": True, "action": "deny"},
            "files": {"read_roots": [str(root)]},
            "tools": {
                "Read": {"args": {"file_path": {"type": "path", "required": True}}},
                "fetch": {"returns_untrusted": True, "args": {}},
            },
        }
    )
    session = Session()
    session.mark_untrusted("fetch")
    d = ToolGuard(policy).authorize(ToolCall("Read", {"file_path": _outside(root)}), session)
    assert d.verdict is Verdict.DENY
    assert not any("attacker" in p for p in resolved)
