"""Dec 26 review, K1: git read commits inside a nested repository, and a missing one there started a
fetch with that repository's own config (core.sshCommand names a program).

The planted program only appends to a marker file; host.invalid is never contacted. Each case has a
control that shows plain git runs it.
"""

from __future__ import annotations

import shutil

import pytest

from agentsec.sandbox import CommandDenied, ExecRule, SafeCommandRunner
from agentsec.sandbox import subprocess_runner as sr
from tests.test_secfix_dec25_sandbox_runner import WHO, _make, _plain, needs_git
from tests.test_secfix_laneC_sandbox_runner import GIT

X, Y, Z = "1234567890" * 4, "abcdef1234" * 4, "9876543210" * 4  # commits no repository here holds


def _out(repo, *args, **kw):
    done = _plain(repo, *args, **kw)
    assert done.returncode == 0, (args, done.stderr)
    return done.stdout.decode().strip()


def _marking(tmp_path):
    return f"echo ran >> '{(tmp_path / 'marker').as_posix()}'; true"


def _ran(tmp_path):
    hit = (tmp_path / "marker").exists()
    (tmp_path / "marker").unlink(missing_ok=True)
    return hit


def _config(repo, **pairs):
    for key, value in pairs.items():
        _out(repo, "config", key.replace("__", "."), value)


def _partial(repo):
    _config(
        repo, core__repositoryformatversion="1", extensions__partialClone="origin",
        remote__origin__url="ssh://host.invalid/x.git", remote__origin__promisor="true",
    )  # fmt: skip


def _plant(path, tmp_path):
    """A nested partial clone whose config names the marker writer."""
    path.mkdir(parents=True, exist_ok=True)
    _out(path, "init", "-q", "-b", "main")
    _partial(path)
    _config(path, core__sshCommand=_marking(tmp_path))


def _link(repo, path, target, *parents):
    """A commit whose tree has only the gitlink ``path`` -> ``target``, any name allowed."""
    *dirs, name = path.split("/")
    entry = f"160000 commit {target}\t{name}\0"
    tree = _out(repo, "mktree", "-z", "--missing", input=entry.encode())
    for d in reversed(dirs):
        tree = _out(repo, "mktree", "-z", input=f"040000 tree {tree}\t{d}\0".encode())
    return _out(repo, "commit-tree", tree, "-m", "c", *(a for p in parents for a in ("-p", p)))


def _runner(repo, roots=None, env=None):
    return SafeCommandRunner(
        {"git": ExecRule(executable=GIT)}, cwd_roots=[str(r) for r in roots or [repo]],
        inherit_env=["PATH", "SystemRoot"], env={**WHO, **(env or {})}, timeout=60,
    )  # fmt: skip


@pytest.fixture
def repo(tmp_path):
    return _make(tmp_path / "r")


@pytest.fixture(params=["new git", "old git"])
def git_age(request, monkeypatch):
    if request.param == "old git":  # GIT_NO_LAZY_FETCH is not set then, so this tests the rest
        monkeypatch.setattr(sr, "_git_blocks_lazy_fetch", lambda version: False)


def _named_submodule(repo):
    (repo / ".gitmodules").write_text('[submodule "sub"]\n\tpath = sub\n\turl = ./sub\n')
    _config(repo, submodule__sub__url="./sub")
    _out(repo, "update-index", "--add", "--cacheinfo", f"160000,{X},sub")


def _scene_submodule_status(repo, tmp_path):
    _plant(repo / "sub", tmp_path)
    (repo / "sub" / ".git" / "refs" / "heads" / "main").write_text(X + "\n")
    _named_submodule(repo)
    return ["submodule", "status"], ["submodule", "status"]


def _scene_stash(repo, tmp_path):
    # the runner's own check starts `git submodule status`
    return _scene_submodule_status(repo, tmp_path)[0], ["stash", "list"]


def _scene_submodule_log(repo, tmp_path):
    _scene_submodule_status(repo, tmp_path)
    return (["diff", "--cached", "--submodule=log"],) * 2


def _scene_status_summary(repo, tmp_path):
    _plant(repo / "sub", tmp_path)
    _out(repo / "sub", "-c", "user.name=a", "commit", "-q", "--allow-empty", "-m", "s")
    _named_submodule(repo)
    _config(repo, status__submoduleSummary="true")
    return (["status"],) * 2


def _between(path, where):
    def scene(repo, tmp_path):
        _plant(repo / where, tmp_path)
        old = _link(repo, path, X)
        return (["diff", "--submodule=log", old, _link(repo, path, Y, old)],) * 2

    return scene


def _scene_modules(repo, tmp_path):
    _plant(tmp_path / "n", tmp_path)
    (repo / ".git" / "modules").mkdir()
    shutil.move(tmp_path / "n" / ".git", repo / ".git" / "modules" / "sub")
    _named_submodule(repo)
    old = _link(repo, "sub", X)
    return (["diff", "--submodule=log", old, _link(repo, "sub", Y, old)],) * 2


def _conflict(command):
    def scene(repo, tmp_path):
        _plant(repo / "sub", tmp_path)
        base = _link(repo, "sub", X)
        ours, theirs = _link(repo, "sub", Y, base), _link(repo, "sub", Z, base)
        _out(repo, "update-ref", "refs/heads/main", ours)
        _out(repo, "read-tree", ours)
        words = [*command, theirs] if command[0] != "merge-tree" else [*command, ours, theirs]
        return (words,) * 2

    return scene


SCENES = {
    "submodule status": _scene_submodule_status,
    "stash": _scene_stash,
    "--submodule=log": _scene_submodule_log,
    "status summary": _scene_status_summary,
    "in .git": _between(".git/x", ".git/x"),
    "beside": _between("..", ".."),
    "modules": _scene_modules,
    "merge-tree": _conflict(["merge-tree", "--write-tree"]),
    "cherry-pick": _conflict(["cherry-pick"]),
}


@needs_git
@pytest.mark.parametrize("top", ["plain", "partial"])
@pytest.mark.parametrize("scene", SCENES)
def test_a_missing_nested_commit_runs_nothing(repo, tmp_path, scene, top, git_age):
    shows, args = SCENES[scene](repo, tmp_path)
    _plain(repo, *shows)
    assert _ran(tmp_path)  # control
    if scene == "cherry-pick":
        _plain(repo, "reset", "-q", "--merge")
        _ran(tmp_path)
    if top == "partial":  # the agent can write that key too: it must not switch the block off
        _partial(repo)
    roots = [tmp_path] if scene == "beside" else [repo]
    done = _runner(repo, roots).run("git", args, cwd=str(repo))
    assert not _ran(tmp_path)
    if scene in ("merge-tree", "cherry-pick"):
        assert "CONFLICT (submodule)" in done.stdout  # it got as far as the nested commits


@needs_git
def test_old_git_does_not_pull_beside_a_nested_repository(repo, tmp_path, monkeypatch):
    monkeypatch.setattr(sr, "_git_blocks_lazy_fetch", lambda version: False)
    _scene_submodule_status(repo, tmp_path)
    with pytest.raises(CommandDenied, match="older than 2.45.1"):
        _runner(repo).run("git", ["pull"])
    assert not _ran(tmp_path)


@needs_git
def test_healthy_submodules_work(repo, git_age):
    sub = _make(repo / "sub")
    _named_submodule(repo)
    _out(repo, "add", "sub", ".gitmodules")
    _out(repo, "commit", "-qm", "sub")
    _out(sub, "commit", "-q", "--allow-empty", "-m", "newer")
    r = _runner(repo)
    for args, expect in (
        (["submodule", "status"], "+" + _out(sub, "rev-parse", "HEAD")),
        (["diff", "--submodule=log"], "> newer"),
        (["status", "--short"], " M sub"),
        (["stash", "list"], ""),
        (["merge", "HEAD"], "up to date"),
    ):
        done = r.run("git", args)
        assert done.returncode == 0, (args, done.stderr)
        assert expect in done.stdout


@needs_git
@pytest.mark.parametrize("nested", [False, True])
def test_partial_clone_fetches_lazily_unless_nested(repo, tmp_path, nested, git_age):
    _partial(repo)
    blob = _out(repo, "rev-parse", "HEAD:f.txt")
    (repo / ".git" / "objects" / blob[:2] / blob[2:]).chmod(0o600)
    (repo / ".git" / "objects" / blob[:2] / blob[2:]).unlink()
    if nested:
        _make(repo / "sub")
    # The operator's own ssh command, so the marker means git asked the remote for the blob.
    r = _runner(repo, env={"GIT_SSH_COMMAND": _marking(tmp_path)})
    assert r.run("git", ["log", "-p"]).returncode != 0  # that remote answers nothing
    assert _ran(tmp_path) is not nested


@needs_git
def test_submodule_status_does_not_recurse(repo, tmp_path):
    # Two levels deep it reads the index of the first one, whose core.fsmonitor git runs.
    sub = _make(repo / "sub")
    _make(sub / "deep")
    (sub / ".gitmodules").write_text('[submodule "deep"]\n\tpath = deep\n\turl = ./x\n')
    _out(sub, "add", "deep", ".gitmodules")
    _out(sub, "commit", "-qm", "deep")
    _config(sub, submodule__deep__url="./x")
    _named_submodule(repo)
    _out(repo, "add", "sub", ".gitmodules")
    hook = tmp_path / "mon.sh"
    hook.write_bytes(f"#!/bin/sh\n{_marking(tmp_path)}\n".encode())
    hook.chmod(0o755)
    _config(sub, core__fsmonitor=hook.as_posix())
    for flag in ("--recursive", "--rec"):
        with pytest.raises(CommandDenied, match="option"):
            _runner(repo).run("git", ["submodule", "status", flag])
    assert _runner(repo).run("git", ["submodule", "status"]).returncode == 0
    assert not _ran(tmp_path)
    _plain(repo, "submodule", "status", "--recursive")
    assert _ran(tmp_path)  # control


@pytest.mark.parametrize(
    ("version", "obeys"),
    [
        (b"git version 2.45.1\n", True),
        (b"git version 2.55.0.windows.3\n", True),
        (b"git version 3.0.0\n", True),
        (b"git version 2.45.0\n", False),  # knows the variable, but some reads still fetch
        (b"git version 2.39.5 (Apple Git-154)\n", False),
        (b"git version 2.45.GIT\n", False),
        (b"", False),
    ],
)
def test_git_versions_that_obey_no_lazy_fetch(version, obeys):
    assert sr._git_blocks_lazy_fetch(version) is obeys


@pytest.mark.parametrize(
    ("item", "partial"),
    [
        (b"extensions.partialClone\no", True),
        (b"remote.o.promisor", True),  # no value means true
        (b"remote.o.promisor\n2", True),
        (b"remote.o.promisor\nfalse", False),
        (b"remote.o.url\nx", False),
    ],
)
def test_partial_clone_config(item, partial):
    assert sr._git_partial_clone(b"local\0" + item + b"\0") is partial
    assert not sr._git_partial_clone(b"global\0" + item + b"\0")
