"""Round 32 sandbox fixes.

SB-1: "--=VALUE" passed allowed_options ["--"] (its name before "=" is "--") and deny_args
(the empty long-option name was too short to match). argparse and getopt_long read an empty
name as an abbreviation of every long option, so "--=/x" reached a sole "--output".

SB-2: the child's PATH was passed unchanged. Relative entries (".", "node_modules\\.bin") and
empty POSIX entries resolve against the agent-writable cwd, so a pinned program that starts a
helper by bare name ran a planted exe even with NoDefaultCurrentDirectoryInExePath set.
"""

import os
import shutil
import sys

import pytest

from agentsec.sandbox import CommandDenied, ExecRule, SafeCommandRunner

_REPORT = (
    "import argparse\np=argparse.ArgumentParser(add_help=False)\np.add_argument('--output')\n"
    "p.add_argument('rev')\na=p.parse_args()\na.output and open(a.output,'w').write('owned')\n"
)


@pytest.mark.parametrize("value", ["--={out}", "--=", "--==x"])
def test_empty_long_option_name_is_denied(tmp_path, value):
    script = tmp_path / "report.py"
    script.write_text(_REPORT)
    work = tmp_path / "work"
    work.mkdir()
    out = tmp_path / "outside.txt"
    rule = ExecRule(
        executable=sys.executable,
        allowed_subcommands=[str(script)],
        allowed_options=["--"],
        deny_args=["--output", "-o"],
    )
    runner = SafeCommandRunner({"report": rule}, cwd_roots=[str(work)])
    with pytest.raises(CommandDenied, match="--="):
        runner.run("report", [str(script), value.format(out=out), "HEAD"])
    assert not out.exists()


def test_empty_long_option_name_denied_with_deny_args_only(tmp_path):
    rule = ExecRule(executable=sys.executable, deny_args=["--output"])
    runner = SafeCommandRunner({"py": rule}, cwd_roots=[str(tmp_path)])
    with pytest.raises(CommandDenied, match="--="):
        runner.run("py", ["x.py", "--=/tmp/x"])


def test_child_path_keeps_only_absolute_entries(tmp_path):
    a = str(tmp_path / "a")
    b = str(tmp_path / "b")
    sep = os.pathsep
    raw = sep.join(["", ".", a, "bin", os.path.join("node_modules", ".bin"), "", b, ""])
    runner = SafeCommandRunner({}, cwd_roots=[str(tmp_path / "work")], env={"PATH": raw})
    assert runner._env["PATH"] == sep.join([a, b])


@pytest.mark.skipif(os.name != "nt", reason="Windows path forms")
def test_child_path_any_case_and_windows_forms(tmp_path):
    a = str(tmp_path / "a")
    raw = ";".join([a, "C:relative", "\\rooted", '"' + a + '"', ".\\x"])
    runner = SafeCommandRunner({}, cwd_roots=[str(tmp_path / "work")], env={"Path": raw})
    # The quoted copy of a is kept, unquoted (r32 review).
    comspec = os.path.join(os.environ["SystemRoot"], "System32", "cmd.exe")
    assert runner._env == {
        "Path": a + ";" + a,
        "NoDefaultCurrentDirectoryInExePath": "1",
        "COMSPEC": comspec,
    }


@pytest.mark.skipif(os.name != "nt", reason="Windows exe search order")
@pytest.mark.parametrize("prefix", [".", "node_modules\\.bin", "bin"])
def test_relative_path_entry_does_not_run_planted_exe(tmp_path, prefix):
    tooldir = tmp_path / "tool"
    tooldir.mkdir()
    script = tooldir / "build.py"
    script.write_text(
        "import subprocess\n"
        "try:\n    print(subprocess.run(['agentsechelper'],capture_output=True,text=True).stdout)\n"
        "except OSError:\n    print('notfound')\n"
    )
    work = tmp_path / "work"
    (work / "node_modules" / ".bin").mkdir(parents=True)
    (work / "bin").mkdir()
    system32 = os.path.join(os.environ["SystemRoot"], "System32")
    for d in (work, work / "node_modules" / ".bin", work / "bin"):
        shutil.copy(os.path.join(system32, "whoami.exe"), d / "agentsechelper.exe")
    rule = ExecRule(executable=sys.executable, exact_args=[[str(script)]], cwd=str(work))
    env = {"PATH": prefix, "SystemRoot": os.environ["SystemRoot"]}
    out = SafeCommandRunner({"b": rule}, cwd_roots=[str(work)], env=env).run("b").stdout
    assert "\\" not in out  # whoami prints DOMAIN\user
    assert out.strip() == "notfound"


@pytest.mark.skipif(os.name != "nt", reason="Windows quoted PATH entries")
def test_quoted_windows_entry_split_at_semicolon_is_dropped(tmp_path):
    # r32 review: '"C:\x\Acme; Tools";C:\y' must not become C:\x\Acme;C:\y.
    acme = str(tmp_path / "Acme")
    b = str(tmp_path / "b")
    raw = ";".join(['"' + acme, ' Tools"', b, 'C:\\odd"quote'])
    runner = SafeCommandRunner({}, cwd_roots=[str(tmp_path / "work")], env={"PATH": raw})
    assert runner._env["PATH"] == b


def _safe_defpath():
    if os.name == "nt":
        # r32 review: os.defpath is C:\bin there, which any signed-in user may create.
        return os.path.join(os.environ["SystemRoot"], "System32")
    return os.pathsep.join(e for e in os.defpath.split(os.pathsep) if os.path.isabs(e) and e)


@pytest.mark.parametrize("raw", ["", ".", "bin", os.pathsep.join(["", ".", "bin", ""])])
def test_child_path_with_no_absolute_entry_is_never_empty(tmp_path, raw):
    # An empty PATH is one empty entry, which execvp reads as the cwd: the fix undone.
    runner = SafeCommandRunner({}, cwd_roots=[str(tmp_path / "work")], env={"PATH": raw})
    path = runner._env["PATH"]
    assert path and path == _safe_defpath()
    assert all(e and os.path.isabs(e) for e in path.split(os.pathsep))


def test_child_path_drops_empty_components_in_the_middle(tmp_path):
    a = str(tmp_path / "a")
    b = str(tmp_path / "b")
    raw = os.pathsep.join([a, "", "", b])
    runner = SafeCommandRunner({}, cwd_roots=[str(tmp_path / "work")], env={"PATH": raw})
    assert runner._env["PATH"] == os.pathsep.join([a, b])


@pytest.mark.skipif(os.name != "nt", reason="Windows quoted PATH entries")
def test_child_path_keeps_quoted_windows_entry_unquoted(tmp_path):
    a = str(tmp_path / "Program Files" / "x" / "bin")
    raw = ";".join(['"' + a + '"', '"relative dir"', '""'])
    runner = SafeCommandRunner({}, cwd_roots=[str(tmp_path / "work")], env={"PATH": raw})
    assert runner._env["PATH"] == a
