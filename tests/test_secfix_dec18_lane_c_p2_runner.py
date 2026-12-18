"""Lane C pass 2: sandbox runner fixes (dash look-alike options, Windows job kill, cwd race)."""

from __future__ import annotations

import os
import sys
import time

import pytest

from agentsec.sandbox.subprocess_runner import CommandDenied, ExecRule, SafeCommandRunner

PY = os.path.realpath(sys.executable)


def _runner(tmp_path, timeout=20, **rule_kw):
    return SafeCommandRunner(
        {"py": ExecRule(executable=PY, **rule_kw)},
        cwd_roots=[str(tmp_path)],
        timeout=timeout,
        inherit_env=["SystemRoot"],
    )


@pytest.mark.parametrize(
    "dash", ["\u2010", "\u2013", "\u2014", "\u2015", "\u2212", "\ufe58", "\ufe63"]
)
def test_dash_lookalike_hits_deny_args(tmp_path, dash):
    r = _runner(tmp_path, deny_args=["-Command", "-c"])
    with pytest.raises(CommandDenied):
        r.run("py", [dash + "Command", "x"])
    with pytest.raises(CommandDenied):
        r.run("py", [dash + "c", "x"])


@pytest.mark.parametrize("dash", ["\u2013", "\u2014", "\u2015"])
def test_dash_lookalike_checked_by_allowed_options(tmp_path, dash):
    r = _runner(tmp_path, allowed_options=["-NoProfile"])
    with pytest.raises(CommandDenied, match="allowed_options"):
        r.run("py", [dash + "Command", "x"])
    with pytest.raises(CommandDenied, match="allowed_options"):
        r.run("py", [dash + dash + "output=x"])


def test_plain_data_with_inner_dash_still_runs(tmp_path):
    r = _runner(tmp_path, allowed_options=["-c"])
    res = r.run("py", ["-c", "import sys", "a\u2013b"])
    assert res.returncode == 0


_SPAWN = (
    "import subprocess, sys\n"
    'code = \'import sys, time; time.sleep(3); open(sys.argv[1], "w").write("alive")\'\n'
    "subprocess.Popen([sys.executable, '-c', code, sys.argv[1]], start_new_session=True,\n"
    "                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
)


@pytest.mark.skipif(sys.platform != "win32", reason="Job Object kill is Windows-only")
def test_orphaned_grandchild_dies_with_run_windows(tmp_path):
    marker = tmp_path / "orphan_marker.txt"
    res = _runner(tmp_path).run("py", ["-c", _SPAWN, str(marker)])
    assert res.returncode == 0
    time.sleep(5)
    assert not marker.exists(), "a grandchild of the command outlived run()"


@pytest.mark.skipif(sys.platform != "win32", reason="Job Object kill is Windows-only")
def test_timeout_still_kills_windows(tmp_path):
    res = _runner(tmp_path, timeout=1).run("py", ["-c", "import time; time.sleep(30)"])
    assert res.timed_out
