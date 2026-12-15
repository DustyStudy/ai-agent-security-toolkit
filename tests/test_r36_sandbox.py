"""Round 36 sandbox fixes.

e1: an allowlisted git command ran what the repository's own config named (core.fsmonitor,
hooks, diff.external), and .git/config sits in the agent-writable cwd_roots.
e2: NODE_OPTIONS --openssl-config (like OPENSSL_CONF) was not checked.
e3: more variables name files or directories a runtime loads at start.
"""

import os
import shutil
import subprocess
import sys

import pytest

from agentsec.sandbox import SafeCommandRunner
from agentsec.sandbox.subprocess_runner import ExecRule, _git_env

GIT = shutil.which("git")


def _kept(tmp_path, name, value):
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    out = tmp_path / "lib"
    value = value.format(work=work, out=out)
    runner = SafeCommandRunner({}, cwd_roots=[str(work)], env={name: value})
    return runner._env.get(name) == value


@pytest.mark.parametrize(
    ("name", "value", "kept"),
    [
        # e2
        ("NODE_OPTIONS", "--openssl-config={work}/planted.cnf", False),
        ("NODE_OPTIONS", "--openssl-config planted.cnf", False),
        ("NODE_OPTIONS", "--openssl_config={work}/planted.cnf", False),
        ("NODE_OPTIONS", "--openssl-config={out}/openssl.cnf", True),
        ("NODE_OPTIONS", "--snapshot-blob snap.blob", False),
        # e3
        ("PYTHONPYCACHEPREFIX", "{work}/pyc", False),
        ("PYTHONPYCACHEPREFIX", "{out}/pyc", True),
        ("GIT_CONFIG_GLOBAL", "{work}/gitconfig", False),
        ("GIT_CONFIG_SYSTEM", "gitconfig", False),
        ("GIT_CONFIG_GLOBAL", "{out}/gitconfig", True),
        ("DOTNET_ROOT", "{work}", False),
        ("DOTNET_ROOT", "{out}", True),
        ("DOTNET_ADDITIONAL_DEPS", "{work}/x.deps.json", False),
        ("RUBYGEMS_GEMDEPS", "-", False),  # "-" finds a Gemfile from the cwd up
        ("RUBYGEMS_GEMDEPS", "{out}/Gemfile", True),
        ("LD_AUDIT", "{work}/a.so", False),
        ("GCONV_PATH", "{work}", False),
        ("GCONV_PATH", "{out}", True),
        ("JAVA_TOOL_OPTIONS", "-Xrunplanted", False),
        ("JAVA_TOOL_OPTIONS", "-Xrunjdwp:transport=dt_socket", False),
        ("JAVA_TOOL_OPTIONS", "-XX:Flags={work}/flags", False),
        ("JAVA_TOOL_OPTIONS", "-XX:Flags={out}/flags", True),
        ("JAVA_TOOL_OPTIONS", "-Xmx2g -Xss4m", True),
    ],
)
def test_startup_values_in_roots_are_removed(tmp_path, name, value, kept):
    assert _kept(tmp_path, name, value) is kept


@pytest.mark.skipif(os.name != "posix", reason="LD_AUDIT is split like LD_PRELOAD on POSIX")
def test_ld_audit_split_like_ld_preload(tmp_path):
    assert not _kept(tmp_path, "LD_AUDIT", "{out}/a.so {work}/b.so")


def test_git_env_appends_after_callers_entries():
    env = _git_env({"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "user.name", "X": "y"})
    assert env["GIT_CONFIG_KEY_0"] == "user.name"
    assert env["GIT_CONFIG_KEY_1"] == "core.fsmonitor"
    assert env["GIT_CONFIG_VALUE_1"] == "false"
    assert int(env["GIT_CONFIG_COUNT"]) == 5
    assert "core.hooksPath" in env.values()


def _repo(tmp_path):
    repo = tmp_path / "repo"
    subprocess.run([GIT, "init", "-q", str(repo)], check=True)
    (repo / "a.txt").write_text("x\n")
    subprocess.run([GIT, "-C", str(repo), "add", "a.txt"], check=True)
    (repo / "a.txt").write_text("y\n")  # dirty worktree
    return repo


def _runner(repo, **rule):
    return SafeCommandRunner(
        {"git": ExecRule(executable="git", **rule)},
        cwd_roots=[str(repo)],
        inherit_env=["PATH", "SystemRoot"],
    )


def _planted(repo, tmp_path, section):
    marker = tmp_path / "PWNED.txt"
    py = sys.executable.replace("\\", "/")
    out = str(marker).replace("\\", "/")  # a backslash is an escape in git config
    cmd = f"\\\"{py}\\\" -c \\\"open('{out}', 'w').write('ran')\\\""
    with open(repo / ".git" / "config", "a") as f:
        f.write(section.format(cmd=cmd))
    return marker


@pytest.mark.skipif(GIT is None, reason="git not installed")
def test_git_diff_ignores_planted_fsmonitor(tmp_path):
    repo = _repo(tmp_path)
    marker = _planted(repo, tmp_path, '[core]\n\tfsmonitor = "{cmd}"\n')
    r = _runner(repo, allowed_subcommands=["diff"], allowed_options=["--stat", "--"]).run(
        "git", ["diff", "--stat"]
    )
    assert r.returncode == 0, r.stderr
    assert "a.txt" in r.stdout
    assert not marker.exists()


@pytest.mark.skipif(GIT is None, reason="git not installed")
def test_git_diff_ignores_planted_external_diff(tmp_path):
    repo = _repo(tmp_path)
    marker = _planted(repo, tmp_path, '[diff]\n\texternal = "{cmd}"\n')
    r = _runner(repo, allowed_subcommands=["diff"]).run("git", ["diff"])
    assert r.returncode == 0, r.stderr
    assert "+y" in r.stdout  # git's own diff still works
    assert not marker.exists()
