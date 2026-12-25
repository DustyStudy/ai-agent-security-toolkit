"""Lane C pass 3: git options and subcommands that run commands, pwsh and Node deny spellings."""

from __future__ import annotations

import os
import shutil
import sys

import pytest

from agentsec.sandbox.subprocess_runner import (
    CommandDenied,
    ExecRule,
    SafeCommandRunner,
    _denied_spelling,
    _git_runs_option_command,
)

PY = os.path.realpath(sys.executable)
GIT = shutil.which("git")


@pytest.mark.parametrize(
    "args",
    [
        ["grep", "-Ocmd", "x"],
        ["grep", "-O", "x"],
        ["grep", "-nOcmd", "x"],
        ["grep", "-iO", "x"],
        ["grep", "--open-files-in-pager=cmd", "x"],
        ["grep", "--open-files-in-pager", "x"],
        ["grep", "--open-files", "x"],
        ["grep", "--open=cmd", "x"],
        ["bisect", "run", "sh", "-c", "x"],
    ],
)
def test_git_option_command_refused(args):
    assert _git_runs_option_command(args)


@pytest.mark.parametrize(
    "args",
    [
        ["grep", "-n", "x"],
        ["grep", "-eO", "x"],  # -e takes "O" as the pattern
        ["grep", "-A3", "x"],
        ["grep", "-n", "x", "--", "-O"],
        ["log", "-O", "order.txt"],  # log -O<orderfile> reads a file, runs nothing
        ["bisect", "start", "HEAD", "HEAD~1"],
        ["bisect", "good"],
    ],
)
def test_git_option_command_near_miss(args):
    assert not _git_runs_option_command(args)


@pytest.mark.skipif(GIT is None, reason="git not installed")
@pytest.mark.parametrize(
    ("args", "match"),
    [
        (["grep", "-Oecho", "x"], "runs a command"),
        (["bisect", "run", "true"], "runs a command"),
        (["filter-branch", "--tree-filter", "true"], "repository config"),
        (["send-email", "--sendmail-cmd=true", "x.patch"], "repository config"),
        (["imap-send"], "repository config"),
    ],
)
def test_git_runner_refuses(tmp_path, args, match):
    r = SafeCommandRunner(
        {"git": ExecRule(executable=GIT)},
        cwd_roots=[str(tmp_path)],
        inherit_env=["PATH", "SystemRoot"],
        timeout=20,
    )
    with pytest.raises(CommandDenied, match=match):
        r.run("git", args)


PWSH_DENY = ["-Command", "-EncodedCommand", "-File", "-ExecutionPolicy", "-WorkingDirectory"]


@pytest.mark.parametrize(
    "arg",
    [
        "--command", "--c", "--Comm", "-ec", "--ec", "-EC:x", "--encodedcommand", "-ep",
        "--ep", "-ex", "--file", "--f", "-wd", "--wd", "--executionpolicy",
    ],
)  # fmt: skip
def test_pwsh_double_dash_and_alias_denied(arg):
    assert any(_denied_spelling(arg, d) for d in PWSH_DENY)


@pytest.mark.parametrize(
    "arg", ["-NoProfile", "--NoProfile", "-nop", "data.txt", "--", "-", "-eq", "-epx", "-wdx"]
)
def test_pwsh_deny_near_miss(arg):
    assert not any(_denied_spelling(arg, d) for d in PWSH_DENY)


def test_pwsh_double_dash_denied_by_runner(tmp_path):
    r = SafeCommandRunner(
        {"py": ExecRule(executable=PY, deny_args=PWSH_DENY)},
        cwd_roots=[str(tmp_path)],
        inherit_env=["SystemRoot"],
        timeout=20,
    )
    for arg in ("--command", "-ec", "--ec", "-ep"):
        with pytest.raises(CommandDenied, match="denied"):
            r.run("py", [arg, "x"])


NODE_DENY = ["--experimental-loader", "--env-file", "--inspect-brk", "--import"]


@pytest.mark.parametrize(
    "arg",
    ["--experimental_loader=x.mjs", "--env_file=.env", "--inspect_brk", "--experimental_load"],
)
def test_node_underscore_flag_denied(arg):
    assert any(_denied_spelling(arg, d) for d in NODE_DENY)


@pytest.mark.parametrize("arg", ["--no_warnings", "--title=a_b", "--trace_warnings", "app.js"])
def test_node_underscore_near_miss(arg):
    assert not any(_denied_spelling(arg, d) for d in NODE_DENY)


def _git_runner(tmp_path):
    return SafeCommandRunner(
        {"git": ExecRule(executable=GIT)},
        cwd_roots=[str(tmp_path)],
        inherit_env=["PATH", "SystemRoot"],
        timeout=20,
    )


@pytest.mark.skipif(GIT is None, reason="git not installed")
@pytest.mark.parametrize(
    "args",
    [
        ["Filter-Branch", "-f", "--tree-filter", "true"],
        ["Submodule", "foreach", "true"],
        ["LOG"],
        ["difftool--helper", "a", "b"],
        ["mergetool--lib"],
        ["submodule--helper", "foreach", "true"],
        ["web--browse", "http://x.invalid"],
        ["merge-one-file-"],
        ["\u017fubmodule", "foreach", "true"],  # long s: a case-insensitive lookup may fold it
        ["submodule.", "foreach", "true"],  # Windows drops a trailing dot from a file name
    ],
)
def test_git_subcommand_spelling_refused(tmp_path, args):
    with pytest.raises(CommandDenied, match="lowercase"):
        _git_runner(tmp_path).run("git", args)


@pytest.mark.skipif(GIT is None, reason="git not installed")
@pytest.mark.parametrize("sub", ["daemon", "instaweb"])
def test_git_daemon_instaweb_refused(tmp_path, sub):
    with pytest.raises(CommandDenied, match="repository config"):
        _git_runner(tmp_path).run("git", [sub])


@pytest.mark.skipif(GIT is None, reason="git not installed")
@pytest.mark.parametrize(
    "args",
    [
        ["version"],
        ["rev-parse", "--git-dir"],
        ["log", "--format=x--y", "-1"],
        ["log", "a--b"],
        ["for-each-ref", "refs/heads/a--b"],
        ["merge-base", "--is-ancestor", "a--b", "HEAD"],
    ],
)
def test_git_lowercase_subcommand_near_miss(tmp_path, args):
    r = _git_runner(tmp_path)
    r.run("git", ["init", "-q"])
    r.run("git", args)  # may exit non-zero (no commits yet) but is not refused


@pytest.mark.skipif(GIT is None, reason="git not installed")
def test_git_local_difftool_cmd_refused(tmp_path):
    r = _git_runner(tmp_path)
    r.run("git", ["init", "-q"])
    r.run("git", ["config", "difftool.x.cmd", "true"])
    with pytest.raises(CommandDenied, match="difftool.x.cmd"):
        r.run("git", ["status"])
