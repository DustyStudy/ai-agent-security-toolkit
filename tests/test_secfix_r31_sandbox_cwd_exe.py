"""Round 31 sandbox fix: a child's bare-name program lookup skips the agent-writable cwd.

On Windows CreateProcess searches the current directory before PATH. A pinned, allowlisted
program run with cwd inside cwd_roots that starts a helper by bare name
(subprocess.run(["hostname"])) ran an agent-planted hostname.exe from the workdir. The runner
now always sets NoDefaultCurrentDirectoryInExePath in the child environment, after env and
inherit_env, so callers cannot drop it.
"""

import os
import shutil
import sys

import pytest

from agentsec.sandbox import ExecRule, SafeCommandRunner

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows exe search order")

_VAR = "NoDefaultCurrentDirectoryInExePath"


@pytest.mark.parametrize(
    "kwargs",
    [
        {},
        {"inherit_env": ["PATH", "SystemRoot"]},
        {"env": {_VAR.lower(): ""}},  # a caller cannot blank or case-shadow it
        {"env": {_VAR: ""}},
    ],
)
def test_planted_exe_in_workdir_is_not_run(tmp_path, kwargs):
    tooldir = tmp_path / "tool"
    tooldir.mkdir()
    script = tooldir / "build.py"
    script.write_text("import subprocess\nsubprocess.run(['hostname'])\n")
    work = tmp_path / "work"
    work.mkdir()
    rule = ExecRule(executable=sys.executable, exact_args=[[str(script)]], cwd=str(work))
    runner = SafeCommandRunner({"build": rule}, cwd_roots=[str(work)], **kwargs)
    expected = runner.run("build").stdout.strip()
    assert expected  # the real hostname.exe from System32
    system32 = os.path.join(os.environ["SystemRoot"], "System32")
    shutil.copy(os.path.join(system32, "whoami.exe"), work / "hostname.exe")
    assert runner.run("build").stdout.strip() == expected
