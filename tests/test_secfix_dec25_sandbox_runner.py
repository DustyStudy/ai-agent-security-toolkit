"""Dec 25 review: git commands and config that ran a program past the runner's checks.

Each executing case has a control that shows plain git runs the planted script.
"""

from __future__ import annotations

import itertools
import os
import shutil
import subprocess

import pytest

from agentsec.sandbox import CommandDenied, ExecRule, SafeCommandRunner
from agentsec.sandbox.subprocess_runner import (
    _git_command_key,
    _git_global_config_in_roots,
    _git_ignore_submodules_off,
    _git_late_include,
    _git_runs_option_command,
    _git_verbose,
)
from tests.test_secfix_laneC_sandbox_runner import GIT, _g

needs_git = pytest.mark.skipif(GIT is None, reason="git not installed")
needs_lfs = pytest.mark.skipif(
    GIT is None or shutil.which("git-lfs") is None, reason="git-lfs not installed"
)
WHO = {
    f"GIT_{role}_{what}": value
    for role in ("AUTHOR", "COMMITTER")
    for what, value in (("NAME", "a"), ("EMAIL", "a@example.com"))
}
PLAIN_ENV = {
    **os.environ, **WHO, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_EDITOR": ":",
}  # fmt: skip


def _plain(repo, *args, **kw):
    return subprocess.run(
        [GIT, *args], cwd=repo, env=PLAIN_ENV, capture_output=True, timeout=60, **kw
    )


def _make(path):
    """A repository with two commits and evil.sh, which leaves PWNED in its directory."""
    path.mkdir()
    _plain(path, "init", "-q", "-b", "main")
    for text in ("one\n", "two\n"):
        (path / "f.txt").write_text(text)
        _plain(path, "add", "f.txt")
        assert _plain(path, "commit", "-qm", text.strip()).returncode == 0
    _evil(path)
    return path


def _evil(path):
    (path / "evil.sh").write_bytes(b"#!/bin/sh\necho ran >> PWNED\nexit 0\n")
    (path / "evil.sh").chmod(0o755)


@pytest.fixture
def repo(tmp_path):
    return _make(tmp_path / "r")


def _runner(repo, subs=None, env=None, **rule):
    return SafeCommandRunner(
        {"git": ExecRule(executable=GIT, allowed_subcommands=subs, **rule)},
        cwd_roots=[str(repo)],
        inherit_env=["PATH", "SystemRoot"],
        env={**WHO, **(env or {})},
        timeout=60,
    )


def _ran(repo):
    """The planted script ran; forgets it, so a control can be followed by the real check."""
    hits = list(repo.rglob("PWNED"))
    for hit in hits:
        hit.unlink()
    return bool(hits)


def _add_filter_attr(repo):
    (repo / ".gitattributes").write_text("f.txt filter=x\n")
    _plain(repo, "add", ".gitattributes")
    _plain(repo, "commit", "-qm", "attr")


# ---------------------------------------------------------------- bisect view, merge-index


@pytest.mark.parametrize(
    "rest",
    [
        ["run", "./evil.sh"],
        ["view", "bisect", "run", "./evil.sh"],
        ["visualize", "bisect", "run", "./evil.sh"],
        ["view"],
        ["visualize", "--stat"],
        ["view", "log"],
        ["--no-checkout", "view", "log"],
        ["", "view"],
        ["zz"],  # unknown (a custom term too): not on the list
    ],
)
def test_bisect_only_reviewed_forms(rest):
    assert _git_runs_option_command(["bisect", *rest])


@pytest.mark.parametrize(
    "rest",
    [[], ["start", "HEAD", "HEAD~1"], ["bad"], ["good", "HEAD~1"], ["skip"], ["reset"], ["log"]],
)
def test_bisect_ordinary_forms_pass(rest):
    assert not _git_runs_option_command(["bisect", *rest])


@needs_git
def test_bisect_view_does_not_run_a_nested_subcommand(repo):
    nested = ["bisect", "view", "bisect", "run", "./evil.sh"]
    r = _runner(repo, ["bisect"], allowed_options=["--"])
    assert r.run("git", ["bisect", "start", "HEAD", "HEAD~1"]).returncode == 0
    _plain(repo, *nested)
    assert _ran(repo)  # control
    with pytest.raises(CommandDenied):
        r.run("git", nested)
    assert not _ran(repo)
    assert r.run("git", ["bisect", "reset"]).returncode == 0


@needs_git
@pytest.mark.parametrize("args", [["merge-index", "./evil.sh", "f.txt"], ["shell", "-c", "x"]])
def test_subcommands_that_run_their_argument_are_refused(repo, args):
    for r in (_runner(repo), _runner(repo, [args[0]], allowed_options=["--", "-c"])):
        with pytest.raises(CommandDenied, match="its argument names"):
            r.run("git", args)
    assert not _ran(repo)


# ---------------------------------------------------------------- "--" as an option's value


@pytest.mark.parametrize(
    "args",
    [
        ["grep", "-e", "--", "-O./evil.sh", "-e", "two"],
        ["grep", "-e", "--end-of-options", "-O./evil.sh"],
        ["grep", "-ne", "--", "--open-files-in-pager=x"],
        ["grep", "-n", "--", "-O"],  # -n takes no value, but the check cannot know that
        ["rebase", "-X", "--", "-x", "./evil.sh", "HEAD~1"],
        ["rebase", "--strategy-option", "--", "--exec=./evil.sh"],
        ["fetch", "-o", "--", "--upload-pack=x", "origin"],
        ["push", "-o", "--", "--receive-pack=x"],
        ["clone", "-o", "--", "--template=t", "u"],
        ["config", "--default", "--", "--global", "a.b", "x"],
        ["diff", "-S", "--", "--submodule=diff"],
        ["diff", "-S", "--", "--submodule", "diff"],
    ],
)
def test_dashdash_as_a_value_hides_nothing(args):
    assert _git_runs_option_command(args)


def test_dashdash_as_a_value_hides_nothing_from_the_other_scans():
    assert _git_ignore_submodules_off(["status", "-u", "--", "--ignore-submodules=none"])
    assert _git_verbose(["commit", "-m", "--", "-v"])
    listing = b"local\0gpg.program\nx\0"
    assert _git_command_key(listing, ["log", "-S", "--", "--show-signature"]) == "gpg.program"


@pytest.mark.parametrize(
    "args",
    [
        ["grep", "two", "--", "-O"],
        ["grep", "-e", "two", "--", "-Ofile"],
        ["grep", "-e", "--", "--", "-Ofile"],  # the second "--" ends the options
        ["grep", "-f", "-", "--", "-Ofile"],
        ["commit", "-m", "msg", "--", "--exec"],
        ["log", "HEAD", "--", "--submodule=diff"],
    ],
)
def test_dashdash_after_a_positional_still_ends_options(args):
    assert not _git_runs_option_command(args)
    assert not _git_verbose(args)


@needs_git
@pytest.mark.parametrize(
    "args",
    [
        ["grep", "-e", "--", "-O./evil.sh", "-e", "two"],
        ["rebase", "-X", "--", "-x", "./evil.sh", "HEAD~1"],
    ],
)
def test_dashdash_value_does_not_reach_git(repo, args):
    _plain(repo, *args)
    assert _ran(repo)  # control
    with pytest.raises(CommandDenied, match="runs a command"):
        _runner(repo, ["grep", "rebase"]).run("git", args)
    assert not _ran(repo)


# ---------------------------------------------------------------- pinned and refused config


@needs_git
def test_autocorrect_does_not_reach_an_alias(repo):
    _g(repo, "config", "help.autocorrect", "immediate")
    _g(repo, "config", "alias.zzqqxx", "!./evil.sh")
    _plain(repo, "zzqqx")
    assert _ran(repo)  # control
    assert _runner(repo).run("git", ["zzqqx"]).returncode != 0
    assert not _ran(repo)


@needs_git
def test_rebase_instruction_format_adds_no_exec_line(repo):
    _plain(repo, "checkout", "-qb", "topic", "HEAD~1")
    (repo / "g.txt").write_text("g\n")
    _plain(repo, "add", "g.txt")
    _plain(repo, "commit", "-qm", "topic")
    _g(repo, "config", "rebase.instructionFormat", "%s%nexec ./evil.sh")
    r = _runner(repo, ["rebase"], allowed_options=["--"]).run("git", ["rebase", "main"])
    assert r.returncode == 0, r.stderr
    assert not _ran(repo)
    _plain(repo, "reset", "-q", "--hard", "ORIG_HEAD")
    _plain(repo, "rebase", "main")
    assert _ran(repo)  # control


@pytest.mark.parametrize(
    ("listing", "args", "key"),
    [
        # commands named by keys the listing did not hold
        (b"local\0gc.recentobjectshook\nx\0", ["commit"], "gc.recentobjectshook"),
        (b"worktree\0gc.recentObjectsHook\nx\0", ["gc"], "gc.recentobjectshook"),
        (b"local\0gc.auto\n1\0", ["gc"], None),
        (b"local\0lfs.extension.foo.clean\nx\0", ["add"], "lfs.extension.foo.clean"),
        (b"local\0lfs.extension.a.b.smudge\nx\0", ["log"], "lfs.extension.a.b.smudge"),
        (b"local\0lfs.extension.foo.priority\n0\0", ["add"], None),
        (b"local\0lfs.customtransfer.z.path\nsh\0", ["add"], "lfs.customtransfer.z.path"),
        (b"local\0lfs.customtransfer.z.args\n;x\0", ["add"], "lfs.customtransfer.z.args"),
        (b"global\0lfs.customtransfer.z.path\nsh\0", ["add"], None),
        (b"local\0lfs.url\nhttps://h/x\0local\0lfs.locksverify\ntrue\0", ["push"], None),
        (b"local\0lfs.https://h/x.access\nbasic\0", ["push"], None),
        # conditional includes: active or not, only the repository's own
        (b"local\0includeif.onbranch:nb.path\nx\0", ["stash"], "includeif.onbranch:nb.path"),
        (b"worktree\0includeif.gitdir:**/wt/.path\nx\0", ["log"], "includeif.gitdir:**/wt/.path"),
        (b"global\0includeif.gitdir:~/work/.path\nx\0", ["status"], None),
        # a linked worktree's own config is never listed
        (
            b"local\0extensions.worktreeconfig\ntrue\0",
            ["worktree", "remove", "wt"],
            "extensions.worktreeconfig",
        ),
        (
            b"local\0extensions.worktreeConfig\0",  # no value: true
            ["worktree", "remove", "--force", "wt"],
            "extensions.worktreeconfig",
        ),
        (b"local\0extensions.worktreeconfig\nfalse\0", ["worktree", "remove", "wt"], None),
        (b"local\0extensions.worktreeconfig\ntrue\0", ["worktree", "add", "wt"], None),
        (b"local\0extensions.worktreeconfig\ntrue\0", ["status"], None),
        # subtree and the foreign-VCS bridges fetch; subtree also commits
        (b"local\0core.sshcommand\nx\0", ["subtree", "add"], "core.sshcommand"),
        (b"local\0core.sshcommand\nx\0", ["svn", "fetch"], "core.sshcommand"),
        (b"local\0credential.helper\nx\0", ["p4", "sync"], "credential.helper"),
        (b"local\0gpg.program\nx\0", ["subtree", "merge"], "gpg.program"),
    ],
)
def test_command_keys(listing, args, key):
    assert _git_command_key(listing, args) == key


LFS = b"\0filter.lfs.process\ngit-lfs filter-process\0"
SSH = b"local\0core.sshcommand\nx\0"


@pytest.mark.parametrize("scope", [b"system", b"global", b"local"])
@pytest.mark.parametrize(
    ("args", "key"),
    [
        (["checkout", "--", "a.bin"], "core.sshcommand"),
        (["switch", "x"], "core.sshcommand"),
        (["restore", "a.bin"], "core.sshcommand"),
        (["bisect", "start"], "core.sshcommand"),
        (["archive", "HEAD"], "core.sshcommand"),
        (["sparse-checkout", "reapply"], "core.sshcommand"),
        (["status"], None),
        (["commit", "-m", "x"], None),
        (["add", "a.bin"], None),
        (["log"], None),
    ],
)
def test_lfs_smudge_counts_as_network(scope, args, key):
    assert _git_command_key(scope + LFS + SSH, args) == key
    assert _git_command_key(scope + LFS, args) is None  # stock LFS alone stays allowed
    assert _git_command_key(SSH, args) is None


@needs_git
@pytest.mark.parametrize(
    ("condition", "args"),
    [("onbranch:nb", ["stash", "branch", "nb"]), ("gitdir:**/worktrees/**", None)],
)
def test_conditional_include_is_refused(repo, condition, args):
    _add_filter_attr(repo)
    (repo / "f.txt").write_text("stashed\n")
    _plain(repo, "stash")
    (repo / ".git" / "x.cfg").write_text(
        '[filter "x"]\n\tclean = ./evil.sh; cat\n\tsmudge = ./evil.sh; cat\n'
    )
    with open(repo / ".git" / "config", "a") as f:
        f.write(f'[includeIf "{condition}"]\n\tpath = x.cfg\n')
    args = args or ["worktree", "add", "wt"]
    with pytest.raises(CommandDenied, match="includeif"):
        _runner(repo, [args[0]], allowed_options=["--"]).run("git", args)
    assert not _ran(repo)


@needs_git
def test_included_file_that_the_command_brings_in(repo):
    # The listing cannot see it: x.cfg appears when `stash branch` checks out the older commit.
    _add_filter_attr(repo)
    (repo / "x.cfg").write_text(
        '[filter "x"]\n\tclean = ./evil.sh; cat\n\tsmudge = ./evil.sh; cat\n'
    )
    _plain(repo, "add", "x.cfg")
    _plain(repo, "commit", "-qm", "cfg")
    (repo / "f.txt").write_text("stashed\n")
    _plain(repo, "stash")
    _plain(repo, "rm", "-q", "x.cfg")
    _plain(repo, "commit", "-qm", "gone")
    _g(repo, "config", "include.path", "../x.cfg")
    args = ["stash", "branch", "nb"]
    with pytest.raises(CommandDenied, match="includes a file inside"):
        _runner(repo, ["stash"]).run("git", args)
    assert _runner(repo, ["status"]).run("git", ["status", "--short"]).returncode == 0
    _plain(repo, *args)
    assert _ran(repo)  # control


def test_late_include(tmp_path):
    root, out = tmp_path / "root", tmp_path / "out"
    root.mkdir()
    out.mkdir()

    def late(value, sub="rebase", scope="local", **env):
        listing = f"{scope}\0include.path\n{value}\0".encode()
        return _git_late_include(listing, [sub], env, [str(root)])

    for value in ("../x.cfg", "x.cfg", "COMMIT_EDITMSG", str(root / "x.cfg"), "~/x.cfg", "~a/x"):
        assert late(value), value
        assert not late(value, sub="status")
        assert not late(value, scope="global")
    assert not late(str(out / "x.cfg"))
    assert not late("~/x.cfg", HOME=str(out))
    assert late("~/x.cfg", HOME=str(root))
    assert late("~/../root/x.cfg", HOME=str(out))


@needs_git
def test_worktree_remove_with_per_worktree_config_is_refused(repo):
    _add_filter_attr(repo)
    _plain(repo, "worktree", "add", "-q", "wt")
    _evil(repo / "wt")
    r = _runner(repo, ["worktree"], allowed_options=["--"])
    _g(repo, "config", "extensions.worktreeConfig", "true")
    (repo / ".git" / "worktrees" / "wt" / "config.worktree").write_text(
        '[filter "x"]\n\tclean = "./evil.sh; cat"\n'
    )
    os.utime(repo / "wt" / "f.txt", (1, 1))
    _plain(repo, "worktree", "remove", "wt")
    assert _ran(repo)  # control
    with pytest.raises(CommandDenied, match="worktreeconfig"):
        r.run("git", ["worktree", "remove", "wt"])
    assert not _ran(repo)
    # Without per-worktree config the same command works.
    _g(repo, "config", "--unset", "extensions.worktreeConfig")
    (repo / "wt" / "evil.sh").unlink()
    done = r.run("git", ["worktree", "remove", "wt"])
    assert done.returncode == 0, done.stderr


@needs_git
def test_recent_objects_hook_is_refused(repo):
    _g(repo, "config", "gc.recentObjectsHook", "./evil.sh")
    for args in (["commit", "--allow-empty", "-m", "x"], ["gc"]):
        with pytest.raises(CommandDenied, match="gc.recentobjectshook"):
            _runner(repo, [args[0]]).run("git", args)


# ---------------------------------------------------------------- nested repositories


def _nested(repo, registered):
    """``repo`` with repository ``sub`` in it as a gitlink, whose own config plants a filter."""
    sub = _make(repo / "sub")
    _plain(repo, "add", "sub")
    if registered:
        (repo / ".gitmodules").write_text('[submodule "sub"]\n\tpath = sub\n\turl = ./x\n')
        _plain(repo, "add", ".gitmodules")
    (repo / "d").mkdir()
    (repo / "d" / "g.txt").write_text("g\n")
    _plain(repo, "add", "d")
    assert _plain(repo, "commit", "-qm", "sub").returncode == 0
    (sub / ".git" / "info" / "attributes").write_text("f.txt filter=x\n")
    _g(sub, "config", "filter.x.clean", "./evil.sh; cat")
    return sub


_CLOCK = itertools.count(1)


def _touch(sub):
    """Stat-dirty, with a time the index has not seen: git must run the filter to compare."""
    t = next(_CLOCK)
    os.utime(sub / "f.txt", (t, t))


NESTED_REFUSED = [
    ["add", "-u"], ["add", "."], ["add", "-A"], ["add", "s*"], ["add", "sub"], ["add", "sub/"],
    ["add", ":/"], ["add", "-u", ":!f.txt"], ["add", "--chmod=+x", "--", "sub"],
    ["add", "--end-of-options", "f.txt"], ["add", "--pathspec-from-file=x"], ["stage", "-u"],
    ["describe", "--always", "--dirty"], ["describe", "--always", "--dirt=x"],
    ["describe", "--always", "--broken"],
]  # fmt: skip


@needs_git
@pytest.mark.parametrize("args", NESTED_REFUSED, ids=" ".join)
def test_unregistered_nested_repository_is_not_looked_into(repo, args):
    sub = _nested(repo, registered=False)
    _touch(sub)
    with pytest.raises(CommandDenied, match="nested repository"):
        _runner(repo, [args[0]]).run("git", args)
    assert not _ran(repo)


@needs_git
@pytest.mark.parametrize("registered", [True, False])
@pytest.mark.parametrize("args", [["rm", "sub"], ["rm", "-r", "."], ["rm", "sub/"]], ids=" ".join)
def test_rm_of_a_nested_repository_is_refused(repo, args, registered):
    sub = _nested(repo, registered)
    _touch(sub)
    with pytest.raises(CommandDenied, match="nested repository"):
        _runner(repo, ["rm"]).run("git", args)
    assert not _ran(repo)


@needs_git
@pytest.mark.parametrize(
    "args", [["diff-files"], ["diff-index", "HEAD"], ["diff-files", "--", "sub"]]
)
def test_plumbing_diffs_ignore_a_nested_work_tree(repo, args):
    sub = _nested(repo, registered=False)
    _touch(sub)
    _plain(repo, *args)
    assert _ran(repo)  # control
    _touch(sub)
    r = _runner(repo, [args[0]]).run("git", args)
    assert r.returncode == 0, r.stderr
    assert not _ran(repo)


def _diverge(repo):
    """Branch ``side`` with a commit main lacks, and the other way round."""
    _plain(repo, "branch", "side")
    (repo / "m.txt").write_text("m\n")
    _plain(repo, "add", "m.txt")
    _plain(repo, "commit", "-qm", "m")
    _plain(repo, "checkout", "-q", "side")
    (repo / "s.txt").write_text("s\n")
    _plain(repo, "add", "s.txt")
    _plain(repo, "commit", "-qm", "s")
    _plain(repo, "checkout", "-q", "main")


STARTS_DIFF_INDEX = [
    ["stash"], ["stash", "create"], ["rebase", "--autostash", "side"],
    ["merge", "--no-edit", "side"], ["merge", "--autostash", "--no-edit", "side"],
]  # fmt: skip


@needs_git
@pytest.mark.parametrize("args", STARTS_DIFF_INDEX, ids=" ".join)
def test_commands_that_diff_the_work_tree_need_named_submodules(repo, args):
    sub = _nested(repo, registered=False)
    _diverge(repo)
    (repo / "f.txt").write_text("dirty\n")
    _touch(sub)
    with pytest.raises(CommandDenied, match="nested repository"):
        _runner(repo, [args[0]]).run("git", args)
    assert not _ran(repo)
    _plain(repo, *args)
    assert _ran(repo)  # control


@needs_git
@pytest.mark.parametrize("args", STARTS_DIFF_INDEX, ids=" ".join)
def test_commands_that_diff_the_work_tree_run_with_named_submodules(repo, args):
    sub = _nested(repo, registered=True)
    _diverge(repo)
    (repo / "f.txt").write_text("dirty\n")
    _touch(sub)
    r = _runner(repo, [args[0]]).run("git", args)
    assert r.returncode == 0, r.stderr
    assert not _ran(repo)


@needs_git
def test_submodule_active_does_not_hide_an_unnamed_repository(repo):
    # `git submodule status` lists only submodule.active paths unless it is given paths.
    sub = _nested(repo, registered=False)
    _g(repo, "config", "submodule.active", "none")
    (repo / "f.txt").write_text("dirty\n")
    _touch(sub)
    with pytest.raises(CommandDenied, match="nested repository"):
        _runner(repo, ["stash"]).run("git", ["stash"])
    assert not _ran(repo)


@needs_git
def test_a_submodule_that_is_not_checked_out_changes_nothing(repo):
    sub = _nested(repo, registered=True)
    shutil.move(sub, repo.parent / "gone")
    sub.mkdir()
    assert _runner(repo, ["add"]).run("git", ["add", "."]).returncode == 0


@needs_git
def test_submodule_name_that_is_not_utf8_is_refused(repo):
    (repo / ".gitmodules").write_bytes(b'[submodule "s\xffb"]\n\tpath = sub\n\tignore = none\n')
    with pytest.raises(CommandDenied, match="UTF-8"):
        _runner(repo, ["status"]).run("git", ["status"])


@needs_git
def test_ordinary_commands_work_beside_a_nested_repository(repo):
    sub = _nested(repo, registered=True)
    r = _runner(repo, ["add", "rm", "describe", "status"])
    (repo / "f.txt").write_text("three\n")
    for args, cwd in (
        (["add", "f.txt"], None),
        (["add", "-u", "--", "f.txt"], None),
        (["add", "g.txt"], "d"),
        (["rm", "-q", "--cached", "d/g.txt"], None),
        (["describe", "--always"], None),
        (["status", "--short"], None),
    ):
        _touch(sub)
        done = r.run("git", args, cwd=cwd)
        assert done.returncode == 0, (args, done.stderr)
    assert not _ran(repo)


@needs_git
def test_add_works_in_a_repository_larger_than_the_output_cap(repo):
    for i in range(40):
        (repo / f"file{i}").write_text("x")
    _plain(repo, "add", ".")
    r = SafeCommandRunner(
        {"git": ExecRule(executable=GIT)}, cwd_roots=[str(repo)],
        inherit_env=["PATH", "SystemRoot"], env=WHO, max_output_bytes=1000,
    )  # fmt: skip
    assert r.run("git", ["add", "-u"]).returncode == 0
    assert r.run("git", ["describe", "--always", "--dirty"]).returncode == 0


# ---------------------------------------------------------------- subtree, LFS, HOME


@needs_git
def test_subtree_with_a_planted_ssh_command_is_refused(repo):
    _g(repo, "config", "core.sshCommand", "./evil.sh")
    with pytest.raises(CommandDenied, match="core.sshcommand"):
        _runner(repo, ["subtree"]).run(
            "git", ["subtree", "add", "--prefix=p", "ssh://h.invalid/x", "main"]
        )
    assert not _ran(repo)


def _lfs(repo):
    for key, value in (("clean", "clean -- %f"), ("smudge", "smudge -- %f"), ("process", "filter-process")):  # fmt: skip
        _g(repo, "config", f"filter.lfs.{key}", f"git-lfs {value}")
    (repo / ".gitattributes").write_text("*.bin filter=lfs -text\n")


@needs_lfs
def test_lfs_smudge_does_not_run_a_planted_ssh_command(repo):
    _lfs(repo)
    pointer = f"version https://git-lfs.github.com/spec/v1\noid sha256:{'ab' * 32}\nsize 5\n"
    oid = _plain(repo, "hash-object", "-w", "--stdin", input=pointer.encode()).stdout.decode()
    _plain(repo, "update-index", "--add", "--cacheinfo", f"100644,{oid.strip()},a.bin")
    _plain(repo, "commit", "-qm", "ptr")
    _g(repo, "config", "lfs.url", "ssh://h.invalid/x")
    _g(repo, "config", "core.sshCommand", "sh evil.sh")
    args = ["checkout", "--", "a.bin"]
    _plain(repo, *args)
    assert _ran(repo)  # control
    with pytest.raises(CommandDenied, match="core.sshcommand"):
        _runner(repo, ["checkout"]).run("git", args)
    assert not _ran(repo)


@needs_lfs
def test_lfs_extension_does_not_run(repo):
    _lfs(repo)
    _g(repo, "config", "lfs.extension.foo.clean", "sh evil.sh")
    _g(repo, "config", "lfs.extension.foo.smudge", "sh evil.sh")
    _g(repo, "config", "lfs.extension.foo.priority", "0")
    (repo / "a.bin").write_text("data\n")
    _plain(repo, "add", "--", "a.bin")
    assert _ran(repo)  # control
    (repo / "a.bin").write_text("data2\n")
    with pytest.raises(CommandDenied, match="lfs.extension.foo"):
        _runner(repo, ["add"]).run("git", ["add", "--", "a.bin"])
    assert not _ran(repo)


@needs_git
@pytest.mark.parametrize(
    ("var", "where"), [("HOME", "gitconfig-file"), ("HOME", "xdg"), ("XDG_CONFIG_HOME", "xdg")]
)
def test_global_config_inside_the_roots_is_not_read(repo, var, where):
    _add_filter_attr(repo)
    text = '[filter "x"]\n\tclean = "./evil.sh; cat"\n'
    if where == "xdg":
        d = repo / "git" if var == "XDG_CONFIG_HOME" else repo / ".config" / "git"
        d.mkdir(parents=True)
        (d / "config").write_text(text)
    else:
        (repo / ".gitconfig").write_text(text)
    os.utime(repo / "f.txt", (1, 1))
    r = _runner(repo, ["status"], env={var: str(repo)}).run("git", ["status", "--short"])
    assert r.returncode == 0, r.stderr
    assert not _ran(repo)


@needs_git
def test_global_config_outside_the_roots_is_still_read(repo, tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    (home / ".gitconfig").write_text("[user]\n\tnickname = kept\n")
    r = _runner(repo, ["config"], env={"HOME": str(home)})
    assert r.run("git", ["config", "user.nickname"]).stdout.strip() == "kept"


def test_global_config_locations(tmp_path, monkeypatch):
    root, out = tmp_path / "root", tmp_path / "out"
    root.mkdir()
    out.mkdir()
    roots = [str(root)]

    def inside(**env):
        return _git_global_config_in_roots({k: str(v) for k, v in env.items()}, roots)

    assert not inside()
    assert not inside(HOME=out)
    assert inside(HOME=root)
    assert inside(HOME=root / "deeper")
    assert inside(HOME=out, XDG_CONFIG_HOME=root)
    assert inside(HOME="relative")  # relative to the agent-writable cwd
    assert not inside(HOME=root, GIT_CONFIG_GLOBAL=out / "cfg")  # git reads only that file
    if os.name == "nt":
        assert inside(USERPROFILE=root)
        assert inside(userprofile=root)
        drive, path = os.path.splitdrive(str(root))
        assert inside(HOMEDRIVE=drive, HOMEPATH=path)
        assert inside(HOME=out, APPDATA=root)
        assert not inside(HOME=out, USERPROFILE=root)  # HOME wins
    else:
        assert not inside(USERPROFILE=root)
        (root / "cfg").write_text("")
        (out / ".gitconfig").symlink_to(root / "cfg")
        assert inside(HOME=out)
