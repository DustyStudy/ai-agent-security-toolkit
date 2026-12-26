"""Dec 26 security review: what the policy hook and approver judge, strict loading, the image."""

from __future__ import annotations

import asyncio
import os
import sys

import pytest

from agentsec.middleware import AuditLogger, MemorySink
from agentsec.sandbox import Decision, Policy, ToolDenied, ToolGuard, Verdict
from agentsec.types import ToolCall


# ---------------------------------------- the path the policy hook, checks and approver judge
def _link_dir(target, link) -> None:
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(target), str(link))  # needs no privilege
    else:
        os.symlink(target, link, target_is_directory=True)


@pytest.fixture
def root(tmp_path):
    r = tmp_path / "root"
    for name in ("public", "private"):
        (r / name).mkdir(parents=True)
        (r / name / "f.txt").write_text(name)
    _link_dir(r / "private", r / "public" / "latest")
    return r


def _public_only(root, seen):
    def ask(call, _):
        seen.append(call.arguments["path"])
        return call.arguments["path"].startswith(str(root / "public"))

    return ask


class _Check:
    def __init__(self, ask):
        self.ask = ask

    def check(self, call, ctx):
        return None if self.ask(call, ctx) else Decision(Verdict.DENY, call.name, ("not public",))


def _guard(root, who, seen, ask=None, **top):
    ask = ask or _public_only(root, seen)
    rule = {
        "args": {"path": {"type": "path", "roots": [str(root)]}},
        "require_approval": who == "approver",
    }
    kwargs = {
        "hook": {"policy_hook": ask},
        "check": {"policy_checks": {"prefix": _Check(ask)}},
        "approver": {"approver": ask},
    }[who]
    return ToolGuard(Policy.from_dict({"version": 2, "tools": {"read": rule}, **top}), **kwargs)


def _read(path):
    with open(path) as f:
        return f.read()


def _run(guard, path, use_async):
    call = ToolCall("read", {"path": str(path)})
    return asyncio.run(guard.aexecute(call, _read)) if use_async else guard.execute(call, _read)


@pytest.mark.parametrize("use_async", [False, True])
@pytest.mark.parametrize("who", ["hook", "check", "approver"])
def test_a_path_that_names_another_file_is_refused_before_anyone_is_asked(root, who, use_async):
    seen: list[str] = []
    guard = _guard(root, who, seen)
    for tail in (("..", "private", "f.txt"), ("latest", "f.txt")):
        with pytest.raises(ToolDenied, match="symlink, '.' or '..'") as denied:
            _run(guard, os.path.join(str(root / "public"), *tail), use_async)
        assert denied.value.decision.reason_code == "arg.invalid"
    assert seen == []
    # A plain path is asked about as the model wrote it, and runs.
    plain = root / "public" / "f.txt"
    assert _run(guard, plain, use_async) == "public"
    assert set(seen) == {str(plain)}


@pytest.mark.parametrize("use_async", [False, True])
@pytest.mark.parametrize("who", ["hook", "check", "approver"])
def test_a_folder_swapped_for_a_link_while_someone_is_asked_is_refused(root, who, use_async):
    def swap(call, _):
        if (root / "public" / "f.txt").exists():
            (root / "public").rename(root / "old")
            _link_dir(root / "private", root / "public")
        return True

    guard = _guard(root, who, [], ask=swap)
    with pytest.raises(ToolDenied, match="changed after authorization"):
        _run(guard, root / "public" / "f.txt", use_async)


def test_links_below_a_root_still_work_when_nobody_is_asked(root):
    link = root / "public" / "latest" / "f.txt"
    tools = {"read": {"args": {"path": {"type": "path", "roots": [str(root)]}}}}
    assert _run(ToolGuard(Policy.from_dict({"version": 2, "tools": tools})), link, False)
    # An approver is configured, but this call needs no approval.
    guard = ToolGuard(Policy.from_dict({"version": 2, "tools": tools}), approver=lambda c, d: False)
    assert _run(guard, link, False) == "private"


def test_monitor_mode_records_the_path_and_still_runs(root):
    sink = MemorySink()
    guard = _guard(root, "hook", [], profile="monitor")
    guard.audit = AuditLogger(sink)
    assert _run(guard, root / "public" / "latest" / "f.txt", False) == "private"
    decisions = [r["data"] for r in sink.records if r["event"] == "tool_decision"]
    assert [d.get("would_block") for d in decisions] == [True]
