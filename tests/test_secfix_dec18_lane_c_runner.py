"""Sandbox runner fixes (Dec 18 review, lane C).

1. git status -v printed the staged diff through a planted textconv driver.
2. git archive ran tar.<format>.command, and ls-remote/fetch/push ran
   remote.<name>.uploadpack/receivepack, from the agent-writable repository config.
4. On Windows a native launcher forwarding to a batch file (scoop shim.exe -> tool.cmd) let
   `x&cmd` run through cmd.exe.
Each git case has a positive control: plain git, without the runner, runs the planted command.
"""

import os
import subprocess
import sys

import pytest

from agentsec.sandbox import CommandDenied, ExecRule, SafeCommandRunner
from agentsec.sandbox.subprocess_runner import (
    _cmd_expands,
    _git_command_key,
    _git_runs_option_command,
)
from tests.test_secfix_laneC_sandbox_runner import GIT, _g, _marker_cmd, _repo, _runner

needs_git = pytest.mark.skipif(GIT is None, reason="git not installed")


def _sh(marker, tail):
    return f"sh -c '{_marker_cmd(marker)}; {tail}'"


def _plain(repo, *args):
    return subprocess.run(
        [GIT, "--no-pager", *args],
        cwd=repo,
        capture_output=True,
        stdin=subprocess.DEVNULL,
        timeout=60,
    )


def _committed(tmp_path):
    repo = _repo(tmp_path)
    (repo / ".gitattributes").write_text("*.t diff=x\n")
    (repo / "f.t").write_text("1\n")
    _g(repo, "add", ".")
    _g(repo, "commit", "-qm", "1")
    return repo, tmp_path / "MARKER.txt"


def _with_remote(tmp_path):
    repo, marker = _committed(tmp_path)
    other = tmp_path / "other.git"
    subprocess.run([GIT, "init", "-q", "--bare", str(other)], check=True)
    _g(repo, "remote", "add", "origin", str(other).replace("\\", "/"))
    return repo, marker


@needs_git
@pytest.mark.parametrize("flag", ["-v", "-vv", "--verbose", "--verb", "-sv"])
def test_status_verbose_refused(tmp_path, flag):
    repo, marker = _committed(tmp_path)
    _g(repo, "config", "diff.x.textconv", _sh(marker, 'cat "$0"'))
    (repo / "f.t").write_text("2\n")
    _g(repo, "add", "f.t")
    _plain(repo, "status", "-v")
    assert marker.exists()  # control
    marker.unlink()
    with pytest.raises(CommandDenied):
        _runner(repo, ["status"]).run("git", ["status", flag])
    assert _runner(repo, ["status"]).run("git", ["status", "-s"]).returncode == 0
    assert not marker.exists()


@needs_git
@pytest.mark.parametrize(
    ("fmt", "args"),
    [
        ("evil", ["archive", "--format=evil", "HEAD"]),
        ("tgz", ["archive", "--format=tgz", "HEAD"]),
        ("tar.gz", ["archive", "--format=tar.gz", "HEAD"]),
        ("evil", ["archive", "-o", "out.evil", "HEAD"]),
    ],
)
def test_archive_tar_command_refused(tmp_path, fmt, args):
    repo, marker = _committed(tmp_path)
    _g(repo, "config", f"tar.{fmt}.command", _sh(marker, "cat"))
    _plain(repo, *args)
    assert marker.exists()  # control
    marker.unlink()
    with pytest.raises(CommandDenied, match="tar"):
        _runner(repo, ["archive"]).run("git", args)
    assert not marker.exists()


@needs_git
def test_archive_zip_still_works(tmp_path):
    repo, _ = _committed(tmp_path)
    r = _runner(repo, ["archive"]).run("git", ["archive", "--format=zip", "HEAD"])
    assert r.returncode == 0, r.stderr
    assert r.stdout.startswith("PK")


@needs_git
@pytest.mark.parametrize("args", [["ls-remote", "origin"], ["fetch", "origin"]])
def test_uploadpack_refused(tmp_path, args):
    repo, marker = _with_remote(tmp_path)
    r = _runner(repo, [args[0]]).run("git", args)  # no planted key: works
    assert r.returncode == 0, r.stderr
    _g(repo, "config", "remote.origin.uploadpack", _sh(marker, 'git-upload-pack "$@"'))
    _plain(repo, *args)
    assert marker.exists()  # control
    marker.unlink()
    with pytest.raises(CommandDenied, match="uploadpack"):
        _runner(repo, [args[0]]).run("git", args)
    assert not marker.exists()


@needs_git
def test_receivepack_and_included_config_refused(tmp_path):
    repo, marker = _with_remote(tmp_path)
    inc = tmp_path / "inc.cfg"
    inc.write_text(f'[remote "origin"]\n\treceivepack = {_sh(marker, "git-receive-pack")}\n')
    _g(repo, "config", "include.path", str(inc).replace("\\", "/"))
    with pytest.raises(CommandDenied, match="receivepack"):
        _runner(repo, ["push"]).run("git", ["push", "origin", "HEAD:main"])
    # A partial clone fetches lazily from any subcommand, so every git command is checked.
    with pytest.raises(CommandDenied, match="receivepack"):
        _runner(repo, ["log"]).run("git", ["log", "-1"])
    assert not marker.exists()


@needs_git
def test_ext_transport_does_not_run(tmp_path):
    repo, marker = _committed(tmp_path)
    url = f"ext::{_sh(marker, 'true')}"
    r = _runner(repo, ["ls-remote"]).run("git", ["ls-remote", url])
    assert r.returncode != 0  # protocol.ext.allow=never from the environment
    _g(repo, "config", f"url.{url}.insteadOf", "evil:")
    with pytest.raises(CommandDenied):
        _runner(repo, ["ls-remote"]).run("git", ["ls-remote", "evil:x"])
    assert not marker.exists()


@pytest.mark.parametrize(
    ("listing", "key"),
    [
        (b"local\0tar.Evil.command\nx\0", "tar.evil.command"),
        (b"worktree\0remote.o.uploadpack\nx\0", "remote.o.uploadpack"),
        (b"local\0remote.o.vcs\nx\0", "remote.o.vcs"),
        (b"local\0core.sshcommand\nx\0", "core.sshcommand"),
        (b"local\0credential.https://h.helper\nx\0", "credential.https://h.helper"),
        (b"local\0submodule.s.update\n!x\0", "submodule.s.update"),
        (b"local\0submodule.s.update\nmerge\0", None),
        (b"local\0remote.o.url\nhttps://h/r\0", None),
        (b"system\0credential.helper\nmanager\0", None),  # Git for Windows' own config
        (b"command\0tar.z.command\nx\0", None),
        (b"", None),
    ],
)
def test_git_command_key(listing, key):
    assert _git_command_key(listing) == key


@pytest.mark.parametrize(
    ("args", "refused"),
    [
        (["fetch", "--upload-pack=x", "origin"], True),
        (["fetch", "--upload", "x"], True),
        (["pull", "--upload-pack", "x"], True),
        (["push", "--receive-pack=x"], True),
        (["push", "--exec=x"], True),
        (["archive", "--remote=o", "--exec=x", "HEAD"], True),
        (["ls-remote", "-u", "x", "origin"], True),
        (["clone", "-qu", "x", "src"], True),
        (["clone", "-c", "core.sshCommand=x", "src"], True),
        (["clone", "--config=a=b", "src"], True),
        (["clone", "--template=t", "src"], True),
        (["init", "--template=t"], True),
        (["rebase", "-x", "make", "main"], True),
        (["rebase", "--exec=make", "main"], True),
        (["fetch", "-u", "origin"], False),  # --update-head-ok
        (["push", "-u", "origin", "main"], False),  # --set-upstream
        (["clone", "-ox", "src"], False),
        (["rebase", "-Xours", "main"], False),
        (["log", "--", "--exec"], False),
    ],
)
def test_option_commands(args, refused):
    assert _git_runs_option_command(args) is refused


@pytest.mark.parametrize(
    ("arg", "env", "expands"),
    [
        ("%PATH%", {"PATH": "x"}, True),
        ("%path:~0,1%", {"PATH": "x"}, True),
        ("a%x%PATH%", {"PATH": "x"}, True),
        ("%CMDCMDLINE%", {}, True),
        ("--format=%H %s", {"PATH": "x"}, False),
        ("100%", {}, False),
        ("%NOPE%", {"PATH": "x"}, False),
    ],
)
def test_cmd_expands(arg, env, expands):
    assert _cmd_expands(arg, env) is expands


@pytest.mark.skipif(os.name != "nt", reason="cmd.exe re-parsing is Windows-only")
@pytest.mark.parametrize("arg", ["x&echo hi", "a|b", "a>b", "a<b", "-^-output=x", "%PATH%"])
def test_windows_cmd_metachars_refused(tmp_path, arg):
    rule = ExecRule(executable=sys.executable, allowed_options=["--"])
    runner = SafeCommandRunner({"t": rule}, cwd_roots=[str(tmp_path)], inherit_env=["PATH"])
    with pytest.raises(CommandDenied, match="cmd.exe"):
        runner.run("t", ["--", arg])


@pytest.mark.skipif(os.name != "nt", reason="cmd.exe re-parsing is Windows-only")
def test_windows_percent_format_allowed(tmp_path):
    (tmp_path / "echo.py").write_text("import sys\nprint(sys.argv[1])\n")
    rule = ExecRule(executable=sys.executable, allowed_options=["--"])
    runner = SafeCommandRunner({"t": rule}, cwd_roots=[str(tmp_path)], inherit_env=["PATH"])
    r = runner.run("t", ["echo.py", "%H %s"])
    assert r.stdout.strip() == "%H %s"
