"""Lane C pass 5: git local transports, work tree and git dir outside the roots, request-pull."""

from __future__ import annotations

import shutil
import subprocess

import pytest

from agentsec.sandbox.subprocess_runner import CommandDenied, ExecRule, SafeCommandRunner

GIT = shutil.which("git")
pytestmark = pytest.mark.skipif(GIT is None, reason="git not installed")
_ID = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgSign=false"]


def _git(cwd, *args):
    subprocess.run([GIT, *_ID, *args], cwd=cwd, check=True, capture_output=True)


def _repo(path):
    path.mkdir(parents=True)
    _git(path, "init", "-q")
    (path / "a.txt").write_text("a\n")
    _git(path, "add", "a.txt")
    _git(path, "commit", "-qm", "init")
    return path


def _runner(root):
    return SafeCommandRunner(
        {"git": ExecRule(executable=GIT)},
        cwd_roots=[str(root)],
        inherit_env=["PATH", "SystemRoot"],
        timeout=20,
    )


def test_push_to_local_path_does_not_run_receive_hooks(tmp_path):
    repo = _repo(tmp_path / "root" / "r")
    marker = tmp_path / "pwned"
    hook = repo / ".git" / "hooks" / "pre-receive"
    hook.write_text(f"#!/bin/sh\necho x > '{marker.as_posix()}'\n", newline="\n")
    hook.chmod(0o755)
    res = _runner(tmp_path / "root").run("git", ["push", ".", "HEAD:refs/heads/y"], cwd="r")
    assert res.returncode != 0
    assert "not allowed" in res.stderr
    assert not marker.exists()


def test_push_to_network_url_not_refused_by_file_pin(tmp_path):
    _repo(tmp_path / "root" / "r")
    res = _runner(tmp_path / "root").run(
        "git", ["push", "https://127.0.0.1:1/x.git", "HEAD"], cwd="r"
    )
    assert "not allowed" not in res.stderr


def test_checkout_refused_when_core_worktree_is_outside(tmp_path):
    repo = _repo(tmp_path / "root" / "r")
    out = tmp_path / "out"
    out.mkdir()
    with open(repo / ".git" / "config", "a") as f:
        f.write(f"[core]\n\tworktree = {out.as_posix()}\n")
    with pytest.raises(CommandDenied, match="outside the allowed roots"):
        _runner(tmp_path / "root").run("git", ["checkout", "--", "."], cwd="r")
    assert not (out / "a.txt").exists()


def test_checkout_refused_when_git_file_points_outside(tmp_path):
    outside = _repo(tmp_path / "out" / "r")
    wt = tmp_path / "root" / "wt"
    wt.mkdir(parents=True)
    (wt / ".git").write_text(f"gitdir: {(outside / '.git').as_posix()}\n")
    with pytest.raises(CommandDenied, match="outside the allowed roots"):
        _runner(tmp_path / "root").run("git", ["checkout", "--", "."], cwd="wt")
    assert not (wt / "a.txt").exists()


def test_ordinary_checkout_and_bare_repo_still_run(tmp_path):
    root = tmp_path / "root"
    repo = _repo(root / "r")
    (repo / "a.txt").write_text("changed\n")
    r = _runner(root)
    assert r.run("git", ["checkout", "--", "."], cwd="r").returncode == 0
    assert (repo / "a.txt").read_text() == "a\n"
    _git(root, "init", "-q", "--bare", "b.git")
    assert r.run("git", ["count-objects"], cwd="b.git").returncode == 0
    assert r.run("git", ["version"]).returncode == 0  # not a repository


@pytest.mark.parametrize(
    ("sub", "key"),
    [
        (["request-pull", "HEAD", "origin"], "core.sshCommand"),
        (["credential", "fill"], "credential.helper"),
    ],
)
def test_request_pull_and_credential_check_transport_keys(tmp_path, sub, key):
    _repo(tmp_path / "root" / "r")
    _git(tmp_path / "root" / "r", "config", key, "touch pwned")
    r = _runner(tmp_path / "root")
    with pytest.raises(CommandDenied, match=key.lower()):
        r.run("git", sub, cwd="r")
    assert r.run("git", ["log", "-1", "--format=%s"], cwd="r").returncode == 0


@pytest.mark.parametrize(
    "args",
    [
        ["--global", "core.sshCommand", "x"],
        ["--glob", "core.sshCommand", "x"],
        ["--system", "core.sshCommand", "x"],
        ["--file", "../../outside.cfg", "core.sshCommand", "x"],
        ["-f", "../../outside.cfg", "core.sshCommand", "x"],
        ["set", "--global", "core.sshCommand", "x"],
    ],
)
def test_config_outside_the_repository_scope_refused(tmp_path, args):
    # Global and system config are not listed before a command: core.sshCommand written there
    # would run on the next push to an ssh URL.
    _repo(tmp_path / "root" / "r")
    with pytest.raises(CommandDenied):
        _runner(tmp_path / "root").run("git", ["config", *args], cwd="r")
    assert not (tmp_path / "outside.cfg").exists()


def test_repository_config_still_written(tmp_path):
    repo = _repo(tmp_path / "root" / "r")
    res = _runner(tmp_path / "root").run("git", ["config", "user.name", "Ann"], cwd="r")
    assert res.returncode == 0, res.stderr
    assert "Ann" in (repo / ".git" / "config").read_text()
