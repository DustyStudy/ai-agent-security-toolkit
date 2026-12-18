"""Lane C pass 2: sandbox runner fixes (dash look-alike options, Windows job kill, cwd race)."""

from __future__ import annotations

import os
import sys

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
