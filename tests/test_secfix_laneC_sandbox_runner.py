"""Sandbox runner fixes: config-defined git hooks, textconv in more subcommands, COMSPEC.

C1: git 2.54+ runs hook.<name>.command for hook.<name>.event from the repository config and
ignores core.hooksPath, so `git diff --stat` ran a planted post-index-change hook.
C2: reflog -p, whatchanged -p, stash list -p and range-diff ran a planted textconv driver;
difftool/mergetool run difftool.<tool>.cmd/mergetool.<tool>.cmd from the same config.
C3: on Windows the child had no COMSPEC, so system()/_popen ran a cmd.exe planted in the cwd.
"""

import os
import re
import shutil
import subprocess
import sys
import time

import pytest

from agentsec.sandbox import CommandDenied, ExecRule, SafeCommandRunner
from agentsec.sandbox.subprocess_runner import _git_shows_diffs, _git_verbose

GIT = shutil.which("git")
_WHO = ["-c", "user.name=a", "-c", "user.email=a@b", "-c", "commit.gpgSign=false"]


def _git_version():
    out = subprocess.run([GIT, "--version"], capture_output=True, text=True).stdout
    return tuple(int(n) for n in re.findall(r"\d+", out)[:2])


def _g(repo, *args):
    subprocess.run([GIT, "-C", str(repo), *_WHO, *args], check=True, capture_output=True)


def _repo(tmp_path):
    repo = tmp_path / "repo"
    subprocess.run([GIT, "init", "-q", str(repo)], check=True)
    return repo


def _runner(repo, subs):
    return SafeCommandRunner(
        {"git": ExecRule(executable="git", allowed_subcommands=subs)},
        cwd_roots=[str(repo)],
        inherit_env=["PATH", "SystemRoot"],
    )


def _marker_cmd(marker):
    # A script file: the command then has no single quotes to end the sh -c '...' around it.
    script = marker.with_suffix(".py")
    script.write_text(f"open({str(marker)!r}, 'a').write('ran')\n")
    py = sys.executable.replace("\\", "/")
    return f'"{py}" "{str(script).replace(chr(92), "/")}"'


@pytest.mark.skipif(GIT is None or _git_version() < (2, 54), reason="needs git 2.54+")
def test_config_defined_hook_does_not_run(tmp_path):
    repo = _repo(tmp_path)
    (repo / "a.txt").write_text("a\n")
    _g(repo, "add", "a.txt")
    _g(repo, "commit", "-qm", "x")
    marker = tmp_path / "HOOK_RAN.txt"
    _g(repo, "config", "hook.x.event", "post-index-change")
    _g(repo, "config", "hook.x.command", _marker_cmd(marker))
    later = time.time() + 5
    os.utime(repo / "a.txt", (later, later))  # stale stat data: diff rewrites the index

    r = _runner(repo, ["diff"]).run("git", ["diff", "--stat"])
    assert r.returncode == 0, r.stderr
    assert not marker.exists()


def _textconv_repo(tmp_path):
    repo = _repo(tmp_path)
    (repo / ".gitattributes").write_text("*.t diff=x\n")
    (repo / "f.t").write_text("1\n")
    _g(repo, "add", ".gitattributes", "f.t")
    _g(repo, "commit", "-qm", "1")
    (repo / "f.t").write_text("2\n")
    _g(repo, "commit", "-qam", "2")
    (repo / "f.t").write_text("3\n")
    _g(repo, "stash", "-q")
    marker = tmp_path / "TEXTCONV_RAN.txt"
    _g(repo, "config", "diff.x.textconv", f"sh -c '{_marker_cmd(marker)}; cat \"$0\"'")
    return repo, marker


@pytest.mark.skipif(GIT is None, reason="git not installed")
def test_textconv_marker_positive_control(tmp_path):
    # Plain git, no runner: the planted driver must write the marker, or the negatives are vacuous.
    repo, marker = _textconv_repo(tmp_path)
    subprocess.run(
        [GIT, "--no-pager", "log", "-p", "-1"],
        cwd=repo,
        capture_output=True,
        stdin=subprocess.DEVNULL,
    )
    assert marker.exists()


@pytest.mark.skipif(GIT is None, reason="git not installed")
@pytest.mark.parametrize(
    "args",
    [
        ["log", "-p", "-1"],
        ["reflog", "-p", "-1"],
        ["reflog", "show", "-p", "-1"],
        ["stash", "list", "-p"],
        ["stash", "show", "-p"],
        ["whatchanged", "-p", "-1", "--i-still-use-this"],
    ],
)
def test_textconv_skipped_for_patch_subcommands(tmp_path, args):
    repo, marker = _textconv_repo(tmp_path)
    r = _runner(repo, [args[0]]).run("git", args)
    if args[0] != "whatchanged":  # git before 2.51 rejects --i-still-use-this
        assert r.returncode == 0, r.stderr
    assert not marker.exists()


@pytest.mark.parametrize("sub", ["range-diff", "difftool", "mergetool", "hook"])
def test_config_command_subcommands_refused(tmp_path, sub):
    with pytest.raises(CommandDenied):
        _runner(tmp_path, [sub]).run("git", [sub, "HEAD~1", "HEAD"])


@pytest.mark.parametrize(
    ("args", "verbose"),
    [
        (["commit", "-v", "-m", "x"], True),
        (["commit", "--verbose"], True),
        (["commit", "--verb"], True),
        (["commit", "-av"], True),
        (["commit", "-qam", "x"], False),
        (["commit", "-msave"], False),
        (["commit", "-qvmx"], True),
        (["commit", "-m", "x", "--", "-v"], False),
        (["status", "-v"], True),
        (["status", "-vv"], True),
        (["status", "--verb"], True),
        (["status", "-sv"], True),
        (["status", "-uv"], False),
        (["status", "-s"], False),
        (["log", "-v"], False),
    ],
)
def test_commit_verbose_detected(args, verbose):
    assert _git_verbose(args) is verbose


@pytest.mark.skipif(GIT is None, reason="git not installed")
def test_commit_verbose_refused_and_textconv_not_run(tmp_path):
    repo, marker = _textconv_repo(tmp_path)
    (repo / "f.t").write_text("4\n")
    with pytest.raises(CommandDenied):
        _runner(repo, ["commit"]).run("git", ["commit", "--dry-run", "-v", "-a"])
    # A repo textconv driver now refuses commit outright; without one, check commit.verbose.
    with pytest.raises(CommandDenied, match="diff.x.textconv"):
        _runner(repo, ["commit"]).run("git", ["commit", "--dry-run", "-a"])
    assert not marker.exists()
    _g(repo, "config", "--unset", "diff.x.textconv")
    _g(repo, "config", "commit.verbose", "true")  # repo config can't turn it back on
    r = _runner(repo, ["commit"]).run("git", ["commit", "--dry-run", "-a"])
    assert "f.t" in r.stdout and "diff --git" not in r.stdout


@pytest.mark.parametrize(
    ("args", "flags"),
    [
        (["reflog"], True),
        (["reflog", "HEAD"], True),
        (["reflog", "expire", "--all"], False),
        (["reflog", "exists", "HEAD"], False),
        (["reflog", "list"], False),
        (["stash"], False),
        (["stash", "push"], False),
        (["stash", "list"], True),
        (["stash", "show"], True),
        (["whatchanged"], True),
        (["status"], False),
    ],
)
def test_which_subcommands_get_no_textconv(args, flags):
    assert _git_shows_diffs(args) is flags


@pytest.mark.skipif(os.name != "nt", reason="Windows C runtime system()")
@pytest.mark.parametrize("env", [{}, {"COMSPEC": "cmd.exe"}, {"comspec": ""}])
def test_system_does_not_run_cmd_planted_in_cwd(tmp_path, env):
    work = tmp_path / "work"
    work.mkdir()
    # A cmd.exe that is not cmd: "cmd.exe /c echo hi" through it prints no "hi".
    system32 = os.path.join(os.environ["SystemRoot"], "System32")
    shutil.copy(os.path.join(system32, "whoami.exe"), work / "cmd.exe")
    # The child's os.system() with a fixed string is the sink under test, not an injection.
    rule = ExecRule(
        executable=sys.executable,
        exact_args=[["-c", "import os; os.system('echo hi')"]],
        cwd=str(work),
    )
    runner = SafeCommandRunner({"py": rule}, cwd_roots=[str(work)], env=env)
    assert runner._env["COMSPEC"].lower() == os.path.join(system32, "cmd.exe").lower()
    assert "hi" in runner.run("py").stdout
