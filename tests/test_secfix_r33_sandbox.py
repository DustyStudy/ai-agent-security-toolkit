"""Round 33 sandbox fixes.

An absolute PATH entry inside cwd_roots was kept, so a pinned program that starts a helper by
bare name ran one the agent wrote there. Such entries are now dropped from the child's PATH.
"""

import os
import shutil
import subprocess
import sys

import pytest

from agentsec.sandbox import ExecRule, SafeCommandRunner


def test_absolute_path_entry_inside_roots_is_dropped(tmp_path):
    work = tmp_path / "work"
    (work / "bin").mkdir(parents=True)
    outside = str(tmp_path / "tools")
    raw = os.pathsep.join([str(work / "bin"), outside, str(work), str(work / "bin" / "..")])
    runner = SafeCommandRunner({}, cwd_roots=[str(work)], env={"PATH": raw})
    assert runner._env["PATH"] == outside


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlinks")
def test_path_entry_through_a_link_inside_roots_is_dropped(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    real = tmp_path / "real"
    real.mkdir()
    (work / "link").symlink_to(real)  # the agent could repoint it
    (tmp_path / "out").symlink_to(work)  # outside, resolves inside
    raw = os.pathsep.join([str(work / "link"), str(tmp_path / "out"), str(real)])
    runner = SafeCommandRunner({}, cwd_roots=[str(work)], env={"PATH": raw})
    assert runner._env["PATH"] == str(real)


@pytest.mark.skipif(os.name != "nt", reason="Windows path forms")
def test_windows_alias_of_entry_inside_roots_is_dropped(tmp_path):
    work = tmp_path / "work"
    (work / "bin").mkdir(parents=True)
    raw = ";".join([str(work / "bin") + ".", '"' + str(work / "bin") + '"', str(work).upper()])
    runner = SafeCommandRunner({}, cwd_roots=[str(work)], env={"PATH": raw})
    assert runner._env["PATH"] == _system32()


@pytest.mark.skipif(os.name != "nt", reason="Windows exe search order")
def test_path_entry_inside_roots_does_not_run_planted_exe(tmp_path):
    tooldir = tmp_path / "tool"
    tooldir.mkdir()
    script = tooldir / "build.py"
    script.write_text(
        "import subprocess\n"
        "try:\n    print(subprocess.run(['agentsechelper'],capture_output=True,text=True).stdout)\n"
        "except OSError:\n    print('notfound')\n"
    )
    work = tmp_path / "work"
    (work / "bin").mkdir(parents=True)
    system32 = os.path.join(os.environ["SystemRoot"], "System32")
    shutil.copy(os.path.join(system32, "whoami.exe"), work / "bin" / "agentsechelper.exe")
    rule = ExecRule(executable=sys.executable, exact_args=[[str(script)]], cwd=str(work))
    env = {"PATH": str(work / "bin"), "SystemRoot": os.environ["SystemRoot"]}
    out = SafeCommandRunner({"b": rule}, cwd_roots=[str(work)], env=env).run("b").stdout
    assert out.strip() == "notfound"


def _system32():
    return os.path.join(os.environ["SystemRoot"], "System32")


def test_root_covering_every_entry_still_gives_no_empty_path(tmp_path):
    anchor = os.path.splitdrive(str(tmp_path))[0] + os.sep
    runner = SafeCommandRunner({}, cwd_roots=[anchor], env={"PATH": str(tmp_path)})
    path = runner._env["PATH"]
    # r33 review: Windows' os.devnull is "nul", relative: "nul\helper.cmd" resolves in the cwd.
    # System32 stays, inside a root or not: OS ACLs keep the agent from writing there.
    assert path == (_system32() if os.name == "nt" else os.devnull)
    assert os.path.isabs(path) and os.path.splitdrive(path)[0] == os.path.splitdrive(anchor)[0]


@pytest.mark.skipif(os.name != "nt", reason="Windows nul device name")
def test_planted_nul_dir_in_cwd_does_not_run(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    nul = "\\\\?\\" + str(work / "nul")  # a dir named "nul" needs the \\?\ prefix
    os.mkdir(nul)
    with open(nul + "\\agentsechelper.cmd", "w") as f:
        f.write("@echo PLANTED\n")
    anchor = os.path.splitdrive(str(tmp_path))[0] + os.sep
    env = {"PATH": str(work), "SystemRoot": os.environ["SystemRoot"]}
    runner = SafeCommandRunner({}, cwd_roots=[anchor], env=env)
    cmd = os.path.join(_system32(), "cmd.exe")
    proc = subprocess.run(  # noqa: S603 - fixed argv
        [cmd, "/c", "agentsechelper"], cwd=work, env=runner._env, capture_output=True, text=True
    )
    assert "PLANTED" not in proc.stdout


@pytest.mark.skipif(os.name != "nt", reason="Windows SystemRoot fallback")
def test_relative_fallback_path_is_refused(tmp_path, monkeypatch):
    monkeypatch.setenv("SystemRoot", "Windows")
    anchor = os.path.splitdrive(str(tmp_path))[0] + os.sep
    with pytest.raises(ValueError, match="absolute"):
        SafeCommandRunner({}, cwd_roots=[anchor], env={"PATH": str(tmp_path)})
