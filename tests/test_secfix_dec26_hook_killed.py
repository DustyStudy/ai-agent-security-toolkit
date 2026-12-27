"""J-1: a hook killed from outside in the middle of a PostToolUse scan leaves the session tainted;
a scan that finishes clean, or that another hook is still running, does not."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

import pytest

from agentsec.integrations import claude_code
from tests.test_claude_code_hook_events import bash
from tests.test_secfix_dec25_hook import TAINT, cli, result_event

# The hook with a scanner stuck in one match, which keeps the GIL: no watchdog can end it.
STUCK_HOOK = """
import re, sys
from agentsec.cli import main
from agentsec.integrations import claude_code
class Stuck:
    max_scan_chars, signals = 200_000, []
    def scan(self, text):
        print("scanning", flush=True)
        re.match(r"(?:a|a)*$", "a" * 60 + "b")
claude_code.build_scanner = lambda **kw: Stuck()
sys.exit(main(["hook", "--deadline", sys.argv[3], "--policy", sys.argv[1], "--state-dir", sys.argv[2]]))
"""


@contextmanager
def stuck_scan(tmp_path: Path, session: str = "s1", deadline: str = "300"):
    """A hook process in the middle of a scan, killed on leaving."""
    policy = tmp_path / "stuck-policy.yaml"
    policy.write_text(TAINT, encoding="utf-8")
    hook = subprocess.Popen(
        [sys.executable, "-c", STUCK_HOOK, str(policy), str(tmp_path / "state"), deadline],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    try:
        assert hook.stdin is not None and hook.stdout is not None
        hook.stdin.write(json.dumps(result_event("PostToolUse", session)).encode())
        hook.stdin.close()
        assert hook.stdout.readline().strip() == b"scanning"  # EOF if the hook ended instead
        yield hook
    finally:
        hook.kill()
        hook.wait(30)
        hook.stdout.close()


def marks(tmp_path: Path) -> list[Path]:
    return list((tmp_path / "state").glob("*.pending"))


def test_a_hook_killed_during_a_scan_leaves_the_session_tainted(tmp_path, monkeypatch):
    assert cli(bash("ls", tmp_path), tmp_path, monkeypatch) == 0
    with stuck_scan(tmp_path):
        pass
    assert not list((tmp_path / "state").glob("*.taint"))
    assert cli(bash("ls", tmp_path), tmp_path, monkeypatch) == 2
    assert cli(bash("ls", tmp_path, "s2"), tmp_path, monkeypatch) == 0  # another session
    # A clean scan after it, in the same session, does not lift that.
    assert cli(result_event("PostToolUse"), tmp_path, monkeypatch) == 0
    assert len(marks(tmp_path)) == 1
    assert cli(bash("ls", tmp_path), tmp_path, monkeypatch) == 2


def test_a_scan_a_parallel_hook_is_running_is_not_taint(tmp_path, monkeypatch):
    with stuck_scan(tmp_path):
        assert cli(bash("ls", tmp_path), tmp_path, monkeypatch) == 0
        assert cli(result_event("PostToolUse"), tmp_path, monkeypatch) == 0  # its own mark only
        assert len(marks(tmp_path)) == 1
        assert cli(bash("ls", tmp_path), tmp_path, monkeypatch) == 0


def test_a_scan_that_outlives_its_deadline_is_taint(tmp_path, monkeypatch):
    # Still running: the agent killed only the shell around it.
    with stuck_scan(tmp_path, deadline="4") as hook:
        time.sleep(5)
        assert hook.poll() is None  # the watchdog could not end it
        assert cli(bash("ls", tmp_path), tmp_path, monkeypatch) == 2


@pytest.mark.parametrize("event", ["PostToolUse", "PostToolUseFailure"])
def test_a_clean_scan_leaves_no_mark_and_an_existing_taint(tmp_path, monkeypatch, event):
    assert cli(result_event(event), tmp_path, monkeypatch) == 0
    assert marks(tmp_path) == []
    assert cli(bash("ls", tmp_path), tmp_path, monkeypatch) == 0
    claude_code.mark_taint(tmp_path / "state", "s1", "result not checked")
    assert cli(result_event(event), tmp_path, monkeypatch) == 0
    assert cli(bash("ls", tmp_path), tmp_path, monkeypatch) == 2


def test_a_mark_that_is_no_plain_file_counts_as_taint(tmp_path, monkeypatch):
    state = tmp_path / "state"
    stem = claude_code._state_file(state, "s1").stem
    mark = state / f"{stem}.x.pending"
    mark.mkdir(parents=True)
    ahead = time.time() + 300
    os.utime(mark, (ahead, ahead)) if os.name == "posix" else None
    assert cli(bash("ls", tmp_path), tmp_path, monkeypatch) == 2


def test_parallel_clean_scans_do_not_taint(tmp_path, monkeypatch):
    policy = tmp_path / "policy.yaml"
    policy.write_text(TAINT, encoding="utf-8")
    argv = ["hook", "--policy", str(policy), "--state-dir", str(tmp_path / "state")]
    code = f"import sys; from agentsec.cli import main; sys.exit(main({argv!r}))"
    events = [result_event("PostToolUse"), bash("ls", tmp_path), result_event("PostToolUse")]
    hooks = []
    for event in events:
        hook = subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE)
        assert hook.stdin is not None
        hook.stdin.write(json.dumps(event).encode())
        hook.stdin.close()
        hooks.append(hook)
    try:
        assert [hook.wait(90) for hook in hooks] == [0, 0, 0]
    finally:
        for hook in hooks:
            hook.kill()
    assert marks(tmp_path) == []
    assert cli(bash("ls", tmp_path), tmp_path, monkeypatch) == 0
