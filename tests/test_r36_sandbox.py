"""Round 36 sandbox fixes.

e1: an allowlisted git command ran what the repository's own config named (core.fsmonitor,
hooks, diff.external), and .git/config sits in the agent-writable cwd_roots.
e2: NODE_OPTIONS --openssl-config (like OPENSSL_CONF) was not checked.
e3: more variables name files or directories a runtime loads at start.
g1: the runner's --no-ext-diff came before the caller's options, so a later --ext-diff won.
g3: blame/annotate ran textconv; cat-file and grep could ask for it.
g5: log.showSignature, commit.gpgSign and tag.gpgSign from the repository ran gpg.program.
g2/g4: the docs say when a git rule is safe at all.
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from agentsec.sandbox import CommandDenied, SafeCommandRunner
from agentsec.sandbox.subprocess_runner import _GIT_SAFE_CONFIG, ExecRule, _git_env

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
    assert int(env["GIT_CONFIG_COUNT"]) == 1 + len(_GIT_SAFE_CONFIG)
    assert "core.hooksPath" in env.values()
    pairs = {env[f"GIT_CONFIG_KEY_{i}"]: env[f"GIT_CONFIG_VALUE_{i}"] for i in range(1, 8)}
    for key in ("log.showSignature", "commit.gpgSign", "tag.gpgSign"):  # g5
        assert pairs[key] == "false"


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


def _textconv(repo, tmp_path):
    (repo / ".gitattributes").write_text("a.txt diff=t\n")
    return _planted(repo, tmp_path, '[diff "t"]\n\ttextconv = "{cmd}"\n')


@pytest.mark.skipif(GIT is None, reason="git not installed")
@pytest.mark.parametrize(
    "args",
    [
        ["diff", "--ext-diff"],
        ["diff", "--ext-diff", "--line-prefix"],  # --line-prefix takes the next argument
        ["diff", "--ext-diff", "--line-prefix", "--", "a.txt"],
        ["diff", "--ext-diff", "--end-of-options", "a.txt"],
    ],
)
def test_git_callers_ext_diff_does_not_override_ours(tmp_path, args):
    repo = _repo(tmp_path)
    marker = _planted(repo, tmp_path, '[diff]\n\texternal = "{cmd}"\n')
    r = _runner(repo, allowed_subcommands=["diff"]).run("git", args)
    assert r.returncode == 0, r.stderr
    assert not marker.exists()


@pytest.mark.skipif(GIT is None, reason="git not installed")
def test_git_callers_textconv_does_not_override_ours(tmp_path):
    repo = _repo(tmp_path)
    marker = _textconv(repo, tmp_path)
    r = _runner(repo, allowed_subcommands=["diff"]).run("git", ["diff", "--textconv"])
    assert r.returncode == 0, r.stderr
    assert "+y" in r.stdout
    assert not marker.exists()


def _commit(repo):
    who = ["-c", "user.name=a", "-c", "user.email=a@b", "-c", "commit.gpgSign=false"]
    subprocess.run([GIT, "-C", str(repo), *who, "commit", "-qm", "i"], check=True)


@pytest.mark.skipif(GIT is None, reason="git not installed")
@pytest.mark.parametrize("sub", ["blame", "annotate"])
def test_git_blame_and_annotate_skip_textconv(tmp_path, sub):
    repo = _repo(tmp_path)
    _commit(repo)
    marker = _textconv(repo, tmp_path)
    r = _runner(repo, allowed_subcommands=[sub]).run("git", [sub, "--textconv", "a.txt"])
    assert r.returncode == 0, r.stderr
    assert not marker.exists()


@pytest.mark.skipif(GIT is None, reason="git not installed")
@pytest.mark.parametrize(
    "args",
    [
        ["cat-file", "--textconv", "HEAD:a.txt"],
        ["cat-file", "--te", "HEAD:a.txt"],  # git accepts the abbreviation
        ["cat-file", "--filters", "HEAD:a.txt"],
        ["cat-file", "--batch", "--textconv"],
        ["grep", "--textconv", "x"],
        ["grep", "--textc", "x"],
    ],
)
def test_git_cat_file_and_grep_refuse_textconv(tmp_path, args):
    repo = _repo(tmp_path)
    _commit(repo)
    marker = _textconv(repo, tmp_path)
    with pytest.raises(CommandDenied):
        _runner(repo, allowed_subcommands=["cat-file", "grep"]).run("git", args)
    assert not marker.exists()


@pytest.mark.skipif(GIT is None, reason="git not installed")
def test_git_cat_file_and_grep_still_work(tmp_path):
    repo = _repo(tmp_path)
    _commit(repo)
    runner = _runner(repo, allowed_subcommands=["cat-file", "grep"])
    assert runner.run("git", ["cat-file", "-p", "HEAD:a.txt"]).stdout == "x\n"
    assert "a.txt" in runner.run("git", ["grep", "-e", "y"]).stdout


@pytest.mark.skipif(GIT is None, reason="git not installed")
def test_git_log_ignores_planted_show_signature(tmp_path):
    repo = _repo(tmp_path)
    _commit(repo)
    git = [GIT, "-C", str(repo)]
    raw = subprocess.run([*git, "cat-file", "commit", "HEAD"], capture_output=True, check=True)
    head, body = raw.stdout.split(b"\n\n", 1)
    sig = b"gpgsig -----BEGIN PGP SIGNATURE-----\n iQ==\n -----END PGP SIGNATURE-----\n"
    signed = (
        subprocess.run(
            [*git, "hash-object", "--literally", "-t", "commit", "-w", "--stdin"],
            input=head + b"\n" + sig + b"\n" + body,
            capture_output=True,
            check=True,
        )
        .stdout.decode()
        .strip()
    )
    subprocess.run([*git, "update-ref", "HEAD", signed], check=True)
    marker = tmp_path / "PWNED.txt"
    gpg = tmp_path / "gpg.sh"  # gpg.program is run directly, not through a shell
    gpg.write_text(f'#!/bin/sh\necho ran > "{marker.as_posix()}"\n')
    gpg.chmod(0o755)
    with open(repo / ".git" / "config", "a") as f:
        f.write(f'[log]\n\tshowSignature = true\n[gpg]\n\tprogram = "{gpg.as_posix()}"\n')
    r = _runner(repo, allowed_subcommands=["log"]).run("git", ["log", "-1"])
    assert r.returncode == 0, r.stderr
    assert not marker.exists()


def test_sandbox_docs_say_when_a_git_rule_is_safe():
    doc = (Path(__file__).resolve().parents[1] / "docs" / "SANDBOX.md").read_text(encoding="utf-8")
    example = doc.split('runner.run("git", ["diff", "--output=/tmp/x"])', 1)[1][:1200]
    assert "only safe when `.git/`" in example
    assert "must also set `allowed_subcommands`" in example
