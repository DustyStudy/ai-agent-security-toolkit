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
    r = _runner(repo, [args[0]]).run("git", args)  # no planted key: a local remote is refused
    assert "not allowed" in r.stderr, r.stderr  # protocol.file.allow=never (pass 5)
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
    ("listing", "args", "key"),
    [
        (b"local\0tar.Evil.command\nx\0", ["log"], "tar.evil.command"),
        (b"worktree\0remote.o.uploadpack\nx\0", ["log"], "remote.o.uploadpack"),
        (b"local\0remote.o.vcs\nx\0", ["log"], "remote.o.vcs"),
        (b"local\0submodule.s.update\n!x\0", ["log"], "submodule.s.update"),
        (b"local\0submodule.s.update\nmerge\0", ["log"], None),
        (b"local\0remote.o.url\nhttps://h/r\0", ["fetch"], None),
        (b"system\0filter.x.clean\nx\0", ["status"], None),  # Git for Windows' own config
        (b"command\0tar.z.command\nx\0", ["archive"], None),
        (b"", ["status"], None),
        # filters, merge drivers, gpg, pagers, trailers: every subcommand
        (b"local\0filter.x.clean\nx\0", ["status"], "filter.x.clean"),
        (b"local\0filter.x.process\nx\0", ["log"], "filter.x.process"),
        (b"local\0merge.x.driver\nx\0", ["merge"], "merge.x.driver"),
        (b"local\0gpg.program\nx\0", ["commit"], "gpg.program"),
        (b"local\0gpg.ssh.program\nx\0", ["commit"], "gpg.ssh.program"),
        (b"local\0gpg.ssh.defaultKeyCommand\nx\0", ["tag"], "gpg.ssh.defaultkeycommand"),
        (b"local\0gpg.program\nx\0", ["log", "-1"], None),  # log.showSignature is pinned off
        (b"local\0gpg.program\nx\0", ["log", "--show-sig"], "gpg.program"),
        (b"local\0gpg.program\nx\0", ["log", "--format=%G?"], "gpg.program"),
        (b"local\0pager.log\nx\0", ["log"], "pager.log"),
        (b"local\0pager.branch\nfalse\0", ["branch"], None),
        (b"local\0trailer.t.cmd\nx\0", ["commit"], "trailer.t.cmd"),
        # stock git-lfs filters pass, anything else is refused
        (b"local\0filter.lfs.clean\ngit-lfs clean -- %f\0", ["status"], None),
        (b"local\0filter.lfs.smudge\ngit-lfs smudge -- %f\0", ["status"], None),
        (b"local\0filter.lfs.process\ngit-lfs filter-process\0", ["status"], None),
        (b"local\0filter.lfs.required\ntrue\0", ["status"], None),
        (b"local\0filter.lfs.process\nsh -c x\0", ["status"], "filter.lfs.process"),
        # diff drivers: only subcommands that get --no-ext-diff --no-textconv
        (b"local\0diff.x.textconv\nx\0", ["log", "-p"], None),
        (b"local\0diff.x.textconv\nx\0", ["status"], "diff.x.textconv"),
        (b"local\0diff.x.command\nx\0", ["format-patch"], "diff.x.command"),
        (b"local\0diff.external\nx\0", ["diff-files"], "diff.external"),
        # transport commands: network subcommands, or every one in a partial clone
        (b"local\0core.sshcommand\nx\0", ["status"], None),
        (b"local\0credential.helper\nx\0", ["log"], None),
        (b"local\0core.sshcommand\nx\0", ["fetch"], "core.sshcommand"),
        (b"local\0credential.https://h.helper\nx\0", ["push"], "credential.https://h.helper"),
        (b"local\0core.askpass\nx\0", ["ls-remote"], "core.askpass"),
        (
            b"local\0remote.o.promisor\ntrue\0local\0core.sshcommand\nx\0",
            ["log"],
            "core.sshcommand",
        ),
        (
            b"local\0extensions.partialclone\no\0local\0credential.helper\nx\0",
            ["show"],
            "credential.helper",
        ),
    ],
)
def test_git_command_key(listing, args, key):
    assert _git_command_key(listing, args) == key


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
        (["archive", "--remote=sub", "HEAD"], True),
        (["archive", "--rem", "sub", "HEAD"], True),
        (["fetch", "--recurse-submodules", "origin"], True),
        (["pull", "--recurse-submodules=yes"], True),
        (["checkout", "--recurse", "main"], True),
        (["fetch", "--no-recurse-submodules", "origin"], False),
        (["submodule", "update", "--init"], True),
        (["submodule", "foreach", "make"], True),
        (["submodule", "--quiet", "sync"], True),
        (["submodule"], False),
        (["submodule", "status", "--quiet"], False),
        (["submodule", "status", "--recursive"], True),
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
        ("%=C:%", {}, True),  # hidden per-drive directory
        ("x%=ExitCode%", {}, True),
        ("--format=%H %s", {"PATH": "x"}, False),
        ("100%", {}, False),
        ("%NOPE%", {"PATH": "x"}, False),
    ],
)
def test_cmd_expands(arg, env, expands):
    assert _cmd_expands(arg, env) is expands


def test_cmd_expands_is_linear_in_percent_signs():
    # Every pair of % signs was examined (cubic with the substring copies).
    import time

    start = time.perf_counter()
    assert _cmd_expands("%a" * 100_000, {"PATH": "x"}) is False
    assert _cmd_expands("%a" * 100_000 + "%PATH%", {"PATH": "x"}) is True
    assert time.perf_counter() - start < 1.0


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


# Reviewer round: keys and paths the first listing missed.


@needs_git
@pytest.mark.parametrize("args", [["status", "--short"], ["diff"], ["add", "f.t"]])
def test_filter_driver_refused(tmp_path, args):
    repo, marker = _committed(tmp_path)
    (repo / ".gitattributes").write_text("*.t filter=x\n")
    _g(repo, "config", "filter.x.clean", _sh(marker, "cat"))
    (repo / "f.t").write_text("2\n")
    _plain(repo, *args)
    assert marker.exists()  # control
    marker.unlink()
    with pytest.raises(CommandDenied, match="filter.x.clean"):
        _runner(repo, [args[0]]).run("git", args)
    assert not marker.exists()


@needs_git
def test_stock_lfs_filter_allowed(tmp_path):
    repo, _ = _committed(tmp_path)
    _g(repo, "config", "filter.lfs.clean", "git-lfs clean -- %f")
    _g(repo, "config", "filter.lfs.process", "git-lfs filter-process")
    _g(repo, "config", "filter.lfs.required", "true")
    assert _runner(repo, ["status"]).run("git", ["status", "--short"]).returncode == 0


@needs_git
def test_merge_driver_refused(tmp_path):
    repo, marker = _committed(tmp_path)
    (repo / ".gitattributes").write_text("*.t merge=x\n")
    _g(repo, "commit", "-qam", "attr")
    _g(repo, "checkout", "-qb", "side")
    (repo / "f.t").write_text("side\n")
    _g(repo, "commit", "-qam", "s")
    _g(repo, "checkout", "-q", "-")
    (repo / "f.t").write_text("main\n")
    _g(repo, "commit", "-qam", "m")
    _g(repo, "config", "merge.x.driver", _sh(marker, "true"))
    with pytest.raises(CommandDenied, match="merge.x.driver"):
        _runner(repo, ["merge"]).run("git", ["merge", "--no-edit", "side"])
    assert not marker.exists()


@needs_git
@pytest.mark.parametrize(
    ("key", "args"),
    [
        ("gpg.program", ["commit", "-S", "--allow-empty", "-m", "x"]),
        ("gpg.ssh.defaultKeyCommand", ["commit", "-S", "--allow-empty", "-m", "x"]),
        ("diff.x.textconv", ["status"]),
    ],
)
def test_more_command_keys_refused(tmp_path, key, args):
    repo, marker = _committed(tmp_path)
    _g(repo, "config", key, _sh(marker, "true"))
    with pytest.raises(CommandDenied, match=key.lower()):
        _runner(repo, [args[0]]).run("git", args)
    assert not marker.exists()


@needs_git
@pytest.mark.parametrize("key", ["core.editor", "sequence.editor"])
def test_editor_pinned(tmp_path, key):
    repo, marker = _committed(tmp_path)
    _g(repo, "config", key, _sh(marker, "true"))
    (repo / "f.t").write_text("2\n")
    _g(repo, "add", "f.t")
    args = ["commit"] if key == "core.editor" else ["rebase", "-i", "HEAD"]
    r = _runner(repo, [args[0]]).run("git", args)
    assert not marker.exists(), r.stderr


@needs_git
def test_fetch_does_not_recurse_into_submodule(tmp_path):
    repo, marker = _committed(tmp_path)
    up = tmp_path / "up"
    subprocess.run([GIT, "init", "-q", str(up)], check=True)
    (up / "u").write_text("u")
    _g(up, "add", ".")
    _g(up, "commit", "-qm", "u")
    _g(repo, "-c", "protocol.file.allow=always", "submodule", "add", "-q", up.as_posix(), "s")
    _g(repo, "commit", "-qm", "sub")
    _g(repo / "s", "config", "remote.origin.uploadpack", _sh(marker, 'git-upload-pack "$@"'))
    _g(repo, "config", "fetch.recurseSubmodules", "true")
    _g(repo, "remote", "add", "origin", up.as_posix())
    _plain(repo, "fetch", "origin")
    assert marker.exists()  # control
    marker.unlink()
    r = _runner(repo, ["fetch"]).run("git", ["fetch", "origin"])
    assert "not allowed" in r.stderr, r.stderr  # local transports refused (pass 5)
    assert not marker.exists()


@needs_git
def test_transport_keys_only_refused_for_network(tmp_path):
    repo, _ = _with_remote(tmp_path)
    _g(repo, "config", "core.sshCommand", "ssh -o BatchMode=yes")
    assert _runner(repo, ["status"]).run("git", ["status", "--short"]).returncode == 0
    with pytest.raises(CommandDenied, match="core.sshcommand"):
        _runner(repo, ["fetch"]).run("git", ["fetch", "origin"])


# The superproject's status/diff ran `git status` inside a submodule, and with it a filter
# planted in the submodule's own config, which the listing never sees.


def _submodule_with_filter(tmp_path):
    repo, marker = _committed(tmp_path)
    up = tmp_path / "up"
    subprocess.run([GIT, "init", "-q", str(up)], check=True)
    (up / "u.txt").write_text("u\n")
    _g(up, "add", ".")
    _g(up, "commit", "-qm", "u")
    _g(repo, "-c", "protocol.file.allow=always", "submodule", "add", "-q", up.as_posix(), "s")
    _g(repo, "commit", "-qm", "sub")
    sub = repo / "s"
    (sub / ".gitattributes").write_text("*.txt filter=x\n")
    (sub / "u.txt").write_text("v\n")
    _g(sub, "config", "filter.x.clean", _sh(marker, "cat"))
    return repo, marker


def _ignore_none_in_gitmodules(repo):
    with (repo / ".gitmodules").open("a") as f:
        f.write("\tignore = none\n")


def _drop_local_section(repo):
    _g(repo, "config", "--remove-section", "submodule.s")
    _ignore_none_in_gitmodules(repo)


def _gitmodules_only_in_index(repo):
    _ignore_none_in_gitmodules(repo)
    _g(repo, "add", ".gitmodules")
    (repo / ".gitmodules").unlink()


@needs_git
@pytest.mark.parametrize(
    "plant",
    [
        lambda repo: None,
        _ignore_none_in_gitmodules,
        lambda repo: _g(repo, "config", "submodule.s.ignore", "untracked"),
        _drop_local_section,
        _gitmodules_only_in_index,
    ],
    ids=["default", "gitmodules-none", "local-untracked", "no-local-keys", "index-gitmodules"],
)
@pytest.mark.parametrize("args", [["status", "--short"], ["diff"]])
def test_submodule_filter_does_not_run(tmp_path, plant, args):
    repo, marker = _submodule_with_filter(tmp_path)
    plant(repo)
    _plain(repo, *args)
    assert marker.exists()  # control
    marker.unlink()
    r = _runner(repo, [args[0]]).run("git", args)
    assert r.returncode == 0, r.stderr
    assert not marker.exists()


@needs_git
def test_ignore_submodules_none_refused(tmp_path):
    repo, marker = _submodule_with_filter(tmp_path)
    for flag in ("--ignore-submodules=none", "--ignore-sub=untracked"):
        with pytest.raises(CommandDenied, match="submodules"):
            _runner(repo, ["status"]).run("git", ["status", flag])
    r = _runner(repo, ["status"]).run("git", ["status", "--ignore-submodules"])
    assert r.returncode == 0, r.stderr
    assert not marker.exists()


@needs_git
def test_normal_submodule_status_runs(tmp_path):
    repo, _ = _committed(tmp_path)
    up = tmp_path / "up"
    subprocess.run([GIT, "init", "-q", str(up)], check=True)
    (up / "u.txt").write_text("u\n")
    _g(up, "add", ".")
    _g(up, "commit", "-qm", "u")
    _g(repo, "-c", "protocol.file.allow=always", "submodule", "add", "-q", up.as_posix(), "s")
    r = _runner(repo, ["status"]).run("git", ["status", "--short"])
    assert r.returncode == 0, r.stderr
    assert "s" in r.stdout


def test_submodule_names_and_cap():
    from agentsec.sandbox.subprocess_runner import _git_submodule_names

    keys = ["submodule.A.b.url", "submodule.x.path", "core.bare", "submodule.y", ""]
    assert _git_submodule_names(keys) == {"A.b", "x"}


@needs_git
def test_too_many_submodule_names_refused(tmp_path):
    repo, _ = _committed(tmp_path)
    (repo / ".gitmodules").write_text(
        "".join(f'[submodule "m{i}"]\n\tpath = m{i}\n' for i in range(65))
    )
    with pytest.raises(CommandDenied, match="more than 64"):
        _runner(repo, ["status"]).run("git", ["status"])


# Lane D: a git global option before the subcommand moved it off args[0], which every git check
# reads, when the rule has no allowed_subcommands.


def _open_runner(repo):
    return SafeCommandRunner(
        {"git": ExecRule(executable="git", deny_args=["--output"])},
        cwd_roots=[str(repo)],
        inherit_env=["PATH", "SystemRoot"],
    )


@needs_git
@pytest.mark.parametrize("prefix", [[], ["--no-pager"], ["-P"], ["--no-pager", "-P"]])
def test_harmless_global_option_keeps_checks(tmp_path, prefix):
    repo, marker = _committed(tmp_path)
    (repo / "f.t").write_text("2\n")
    _g(repo, "config", "diff.external", _sh(marker, "true"))
    _plain(repo, "diff")
    assert marker.exists()  # control
    marker.unlink()
    r = _open_runner(repo).run("git", [*prefix, "diff"])
    assert r.returncode == 0, r.stderr
    assert r.argv[1 : 1 + len(prefix)] == prefix
    assert not marker.exists()
    with pytest.raises(CommandDenied, match="hook"):
        _open_runner(repo).run("git", [*prefix, "hook", "run", "x"])


@needs_git
@pytest.mark.parametrize(
    "args",
    [
        ["-c", "alias.zz=!true", "zz"],
        ["-calias.zz=!true", "zz"],
        ["--config-env=alias.zz=X", "zz"],
        ["--exec-path=/tmp", "zz"],
        ["--exec-path", "/tmp", "zz"],
        ["--exec", "zz"],
        ["-C", "..", "status"],
        ["--git-dir=..", "status"],
        ["--work-tree=..", "status"],
        ["--namespace=x", "status"],
        ["--super-prefix=x", "status"],
        ["--list-cmds=main"],
        ["-p", "log"],
        ["--paginate", "log"],
        ["--bare", "log"],
        ["--no-pag", "diff"],
        ["--no-pager", "--html-path"],
    ],
)
def test_other_global_options_refused(tmp_path, args):
    repo, _ = _committed(tmp_path)
    with pytest.raises(CommandDenied, match="global option"):
        _open_runner(repo).run("git", args)


@needs_git
def test_repo_alias_refused(tmp_path):
    repo, marker = _committed(tmp_path)
    _g(repo, "config", "alias.zz", f"!{_sh(marker, 'true')}")
    _g(repo, "config", "alias.st", "status")
    with pytest.raises(CommandDenied, match="alias.zz"):
        _open_runner(repo).run("git", ["zz"])
    # Fail closed: an alias named like the subcommand is refused even for a builtin, which wins.
    with pytest.raises(CommandDenied, match="alias.st"):
        _open_runner(repo).run("git", ["st"])
    assert _open_runner(repo).run("git", ["status"]).returncode == 0
    assert not marker.exists()


# Second review: --submodule=diff ran `git diff` inside a submodule with its own config, and a
# %G format from config (format.pretty, pretty.<name>) ran gpg.program.


@pytest.mark.parametrize(
    ("args", "refused"),
    [
        (["diff", "--submodule=diff"], True),
        (["diff", "--submodule=DIFF"], True),
        (["log", "-p", "--sub=diff"], True),
        (["show", "--submodule", "diff"], True),
        (["diff-files", "-p", "--submodule=diff"], True),
        (["format-patch", "--submod=diff", "-1"], True),
        (["diff", "--submodule"], False),
        (["diff", "--submodule=log"], False),
        (["diff", "--submodule=short"], False),
        (["diff", "--", "--submodule=diff"], False),
    ],
)
def test_submodule_diff_option(args, refused):
    assert _git_runs_option_command(args) is refused


@needs_git
@pytest.mark.parametrize("args", [["diff", "HEAD~1"], ["log", "-p", "-1"], ["show", "HEAD"]])
def test_submodule_diff_config_pinned(tmp_path, args):
    repo, marker = _committed(tmp_path)
    up = tmp_path / "up"
    subprocess.run([GIT, "init", "-q", str(up)], check=True)
    (up / "u.txt").write_text("u\n")
    _g(up, "add", ".")
    _g(up, "commit", "-qm", "u")
    _g(repo, "-c", "protocol.file.allow=always", "submodule", "add", "-q", up.as_posix(), "s")
    _g(repo, "commit", "-qm", "sub")
    sub = repo / "s"
    (sub / "u.txt").write_text("v\n")
    _g(sub, "commit", "-qam", "v")
    _g(repo, "commit", "-qam", "bump")
    _g(sub, "config", "diff.external", _sh(marker, "true"))
    _g(repo, "config", "diff.submodule", "diff")
    _plain(repo, *args)
    assert marker.exists()  # control
    marker.unlink()
    r = _runner(repo, [args[0]]).run("git", args)
    assert r.returncode == 0, r.stderr
    assert not marker.exists()


@needs_git
@pytest.mark.skipif(os.name != "posix", reason="gpg.program is run directly, not through sh")
@pytest.mark.parametrize(
    ("config", "args"),
    [
        (("pretty.sig", "%G?"), ["log", "-1", "--format=sig"]),
        (("format.pretty", "%G?"), ["log", "-1"]),
    ],
)
def test_gpg_program_pinned(tmp_path, config, args):
    repo, marker = _committed(tmp_path)
    raw = subprocess.run([GIT, "-C", str(repo), "cat-file", "commit", "HEAD"], capture_output=True)
    head, body = raw.stdout.split(b"\n\n", 1)
    sig = b"gpgsig -----BEGIN PGP SIGNATURE-----\n iQ==\n -----END PGP SIGNATURE-----\n"
    signed = subprocess.run(
        [GIT, "-C", str(repo), "hash-object", "--literally", "-t", "commit", "-w", "--stdin"],
        input=head + b"\n" + sig + b"\n" + body,
        capture_output=True,
        check=True,
    )
    _g(repo, "update-ref", "HEAD", signed.stdout.decode().strip())
    gpg = tmp_path / "gpg.sh"
    gpg.write_text(f'#!/bin/sh\necho ran > "{marker.as_posix()}"\n')
    gpg.chmod(0o755)
    _g(repo, "config", "gpg.program", gpg.as_posix())
    _g(repo, "config", *config)
    _plain(repo, *args)
    assert marker.exists()  # control
    marker.unlink()
    r = _runner(repo, ["log"]).run("git", args)
    assert r.returncode == 0, r.stderr
    assert not marker.exists()


@needs_git
def test_commit_still_works_with_gpg_pins(tmp_path):
    repo, _ = _committed(tmp_path)
    (repo / "f.t").write_text("2\n")
    rule = ExecRule(executable="git", allowed_subcommands=["commit"])
    runner = SafeCommandRunner(
        {"git": rule},
        cwd_roots=[str(repo)],
        env={"GIT_AUTHOR_NAME": "a", "GIT_AUTHOR_EMAIL": "a@b"}
        | {"GIT_COMMITTER_NAME": "a", "GIT_COMMITTER_EMAIL": "a@b"},
        inherit_env=["PATH", "SystemRoot"],
    )
    r = runner.run("git", ["commit", "-qam", "x"])
    assert r.returncode == 0, r.stderr
    r = runner.run("git", ["commit", "-S", "--allow-empty", "-m", "y"])
    assert r.returncode != 0  # no signing program runs
