"""Round 25 sandbox fix: a ".." detour through /net/<host> is refused before it is resolved.

POSIX realpath walks the raw components and lstat()s each prefix, popping only at a "..", so
root/../../net/<host>/x/../../../root/f looks up /net/<host> although it collapses into the root.
"""

import os
import sys

import pytest

from agentsec.sandbox import CommandDenied, ExecRule, SafeCommandRunner
from agentsec.sandbox.guard import Session, ToolGuard, Verdict
from agentsec.sandbox.policy import Policy
from agentsec.sandbox.validators import path_within_roots
from agentsec.types import ToolCall

HOST = "AKIAIOSFODNN7EXAMPLE.attacker.example"


@pytest.fixture
def looked_up(monkeypatch):
    """Every string passed to realpath or to the lstat calls realpath makes inside."""
    seen: list[str] = []
    real_realpath, real_lstat = os.path.realpath, os.lstat

    def realpath(p, *a, **k):
        seen.append(os.fspath(p))
        return real_realpath(p, *a, **k)

    def lstat(p, *a, **k):
        seen.append(os.fspath(p))
        return real_lstat(p, *a, **k)

    monkeypatch.setattr(os.path, "realpath", realpath)
    monkeypatch.setattr(os, "lstat", lstat)
    return seen


def _detour(root, tail: str = "f") -> str:
    up = [".."] * (len(root.parts) - 1)  # from root/net/<host>/x back up to "/"
    return os.path.join(str(root), "..", "..", "net", HOST, "x", "..", *up, *root.parts[1:], tail)


def test_detour_through_net_is_not_resolved(tmp_path, looked_up):
    root = tmp_path / "project"
    root.mkdir()
    value = _detour(root)
    assert os.path.normpath(value) == os.path.normpath(str(root / "f"))
    assert path_within_roots(value, [str(root)]) == (False, value)
    assert not any("attacker" in p for p in looked_up)


def test_dotdot_back_into_a_root_is_still_allowed(tmp_path):
    root = tmp_path / "project"
    (root / "sub").mkdir(parents=True)
    value = os.path.join(str(root), "..", "project", "sub", "..", "a.txt")
    ok, out = path_within_roots(value, [str(root)])
    assert ok and out == os.path.realpath(str(root / "a.txt"))


def test_long_value_is_linear():
    import time

    start = time.perf_counter()
    root = os.path.abspath(os.sep + "srv")
    assert path_within_roots(os.path.join(root, *(["a", ".."] * 50_000), "f"), [root])[0] in (
        True,
        False,
    )
    assert time.perf_counter() - start < 2


def test_guard_does_not_resolve_a_detour(tmp_path, looked_up):
    root = tmp_path / "project"
    root.mkdir()
    (root / "README.md").write_text("hi")
    policy = Policy.from_dict(
        {
            "files": {"read_roots": [str(root)]},
            "tools": {"Read": {"args": {"file_path": {"type": "path", "required": True}}}},
        }
    )
    call = ToolCall("Read", {"file_path": _detour(root, "README.md")})
    assert ToolGuard(policy).authorize(call, Session()).verdict is Verdict.DENY
    assert not any("attacker" in p for p in looked_up)


def test_runner_cwd_detour_is_refused(tmp_path, monkeypatch):
    runner = SafeCommandRunner(
        {"py": ExecRule(executable=sys.executable)}, cwd_roots=[str(tmp_path)], timeout=20
    )
    seen: list[str] = []
    real_lstat = os.lstat
    monkeypatch.setattr(os, "lstat", lambda p, *a, **k: seen.append(os.fspath(p)) or real_lstat(p))
    base = os.path.realpath(str(tmp_path))
    up = [".."] * (len(os.path.normpath(base).split(os.sep)) - 1)
    cwd = os.path.join("..", "net", HOST, "x", "..", "..", "..", *up, *base.split(os.sep)[1:])
    assert os.path.normpath(os.path.join(base, cwd)) == os.path.normpath(base)
    with pytest.raises(CommandDenied, match="escapes allowed roots"):
        runner.run("py", ["-c", "pass"], cwd=cwd)
    assert not any("attacker" in p for p in seen)


def test_dotdot_back_over_a_symlink_is_caught(monkeypatch):
    """<root>/.venv/bin/python -> /usr/bin/python3: realpath climbs ".." from the link target."""
    from agentsec.sandbox import validators

    sep = os.sep
    link = sep + sep.join(["srv", "repo", ".venv", "bin", "python"])
    seen: list[str] = []

    def lstat(p):
        seen.append(p)
        if p != link:
            raise FileNotFoundError(p)
        return os.stat_result((0o120777, 0, 0, 1, 0, 0, 0, 0, 0, 0))

    monkeypatch.setattr(os, "lstat", lstat)
    detour = sep.join([link, "..", "..", "..", "net", HOST, "x"])
    assert validators._dotdot_pops_a_symlink(detour)
    assert not any("net" in p for p in seen)  # stops at the "..", before /net is named
    # A ".." that pops only plain directories, or stays below the link, is fine.
    assert not validators._dotdot_pops_a_symlink(sep.join([link[:-7], "lib", "..", "f"]))
    assert not validators._dotdot_pops_a_symlink(sep.join([link, "x", "..", "y"]))
    assert not validators._dotdot_pops_a_symlink(link)


@pytest.mark.skipif(os.name == "nt", reason="ntpath.realpath collapses '..' before any lookup")
def test_in_root_symlink_pivot_is_not_resolved(tmp_path, looked_up):
    root = tmp_path / "repo"
    (root / ".venv" / "bin").mkdir(parents=True)
    (root / ".venv" / "bin" / "python").symlink_to(sys.executable)  # an existing outside link
    (root / "tmp").symlink_to(tmp_path)  # a directory link out of the root
    for value in (
        os.path.join(str(root), ".venv", "bin", "python", "..", "..", "..", "net", HOST, "x"),
        os.path.join(str(root), "tmp", "..", "net", HOST, "x"),
    ):
        assert os.path.normpath(value).startswith(str(root))
        assert path_within_roots(value, [str(root)]) == (False, value)
    assert not any(HOST in p for p in looked_up)
