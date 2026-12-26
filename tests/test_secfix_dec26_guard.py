"""Dec 26 security review: what the policy hook and approver judge, strict loading, the image."""

from __future__ import annotations

import asyncio
import os
import re
import sys
import warnings
from pathlib import Path

import pytest
import yaml

from agentsec import configscan
from agentsec.cli import main
from agentsec.middleware import AuditLogger, MemorySink
from agentsec.policy import load_policy
from agentsec.sandbox import Decision, Policy, PolicyError, ToolDenied, ToolGuard, Verdict
from agentsec.types import ToolCall

ROOT = Path(__file__).resolve().parents[1]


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


# --------------------------------------------------- argument rule keys the type does not read
def _arg_policy(arg):
    return Policy.from_dict({"version": 2, "tools": {"t": {"args": {"a": arg}}}})


@pytest.mark.parametrize(
    ("arg", "message"),
    [
        ({"roots": ["/srv"]}, "tools.t.args.a: roots needs type: path; .* on type: string"),
        ({"type": "any", "roots": ["/srv"]}, "roots needs type: path"),
        ({"hosts": ["api.example.com"]}, "hosts needs type: url"),
        ({"type": "path", "schemes": ["https"]}, "schemes needs type: url"),
        ({"block_private": True}, "block_private needs type: url"),
        ({"resolve_dns": False}, "resolve_dns needs type: url"),
        ({"maximum": 100}, "maximum needs type: integer or number or any"),
        ({"type": "boolean", "minimum": 0}, "minimum needs"),
        ({"type": "integer", "pattern": "[0-9]"}, "pattern needs"),
        ({"type": "number", "max_length": 1}, "max_length needs"),
        ({"type": "integer", "deny_patterns": ["x"]}, "deny_patterns needs"),
        ({"root": ["/srv"]}, "unknown key.*'root'.*'roots'"),
        (False, "tools.t.args.a must be a mapping"),
        ([], "tools.t.args.a must be a mapping"),
    ],
)
def test_an_argument_key_that_would_do_nothing_is_a_load_error(arg, message):
    with pytest.raises(PolicyError, match=message):
        _arg_policy(arg)


@pytest.mark.parametrize(
    "arg",
    [
        None,
        {"type": "path", "roots": ["/srv"], "pattern": ".*", "max_length": 9, "enum": ["/srv/a"]},
        {"type": "url", "hosts": ["a.example"], "schemes": ["https"], "deny_patterns": ["x"]},
        {"type": "any", "minimum": 0, "maximum": 9, "pattern": ".*", "max_length": 9},
        {"type": "integer", "minimum": 0, "pattern": None, "max_length": None},  # null: unset
    ],
)
def test_keys_the_type_reads_still_load(arg):
    assert "a" in _arg_policy(arg).tools["t"].args


@pytest.mark.parametrize("files", [None, False, []])
def test_a_blank_files_section_is_a_load_error(files):
    with pytest.raises(PolicyError, match="files must be a mapping"):
        Policy.from_dict({"version": 2, "files": files})


def test_lint_notes_folder_rules_no_argument_uses(tmp_path):
    raw = {"version": 2, "files": {"read_roots": [str(tmp_path)]}}
    note = "files has roots but no allowed tool has a type: path argument"
    assert note in Policy.from_dict({**raw, "tools": {"r": {"args": {"p": {}}}}}).lint()
    path_tool = {"r": {"args": {"p": {"type": "path"}}}}
    assert note not in Policy.from_dict({**raw, "tools": path_tool}).lint()


def _shipped_policies():
    """Every tool policy in the examples, fixtures and docs (fenced YAML blocks)."""
    found = {}
    for top in ("examples", "tests/fixtures", "tests/litellm_e2e/config", "scripts"):
        for path in sorted((ROOT / top).rglob("*.yaml")):
            found[path.relative_to(ROOT).as_posix()] = path.read_text(encoding="utf-8")
    for path in sorted((ROOT / "docs").rglob("*.md")):
        blocks = re.findall(r"(?ms)^```ya?ml\n(.*?)^```", path.read_text(encoding="utf-8"))
        name = path.relative_to(ROOT).as_posix()
        found.update({f"{name}#{i}": block for i, block in enumerate(blocks)})
    for name, text in found.items():
        if re.search(r"(?m)^tools:", text):
            raw = yaml.safe_load(text)
            if "agent" not in raw:  # a capability manifest
                yield pytest.param(raw, id=name)


@pytest.mark.parametrize("raw", list(_shipped_policies()))
def test_every_shipped_policy_loads(raw):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)  # version 1 fixtures
        load_policy(raw)


# ------------------------------------------------------------- the image is the release's wheel
@pytest.mark.parametrize("name", ["Dockerfile", "examples/deploy/envoy-istio/Dockerfile.pdp"])
def test_the_images_build_the_wheel_with_setup_py(name):
    """Without it the agentsec-scan and agentsec-litellm modules land in the image."""
    text = (ROOT / name).read_text(encoding="utf-8")
    copied = re.findall(r"(?m)^COPY (?!--from)(.*) \S+$", text.split("-m build")[0])
    assert "setup.py" in " ".join(copied).split()
    assert "!setup.py" in (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()


def test_inventory_refuses_when_only_some_scan_modules_are_there(tmp_path, monkeypatch, capsys):
    """It printed "0 finding(s)" for a config with a model server open to the network."""
    monkeypatch.setattr(configscan, "INFRA", False)
    assert main(["inventory", str(tmp_path)]) == 1
    assert 'pip install "ai-agent-security-toolkit[scan]"' in capsys.readouterr().err
