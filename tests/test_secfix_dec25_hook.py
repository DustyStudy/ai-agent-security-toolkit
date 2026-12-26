"""agentsec hook: git runs no program the repository controls, comments cannot hide a command or
a commit, an unread result still taints, and rate_limit holds across hook processes."""

from __future__ import annotations

import functools
import io
import json
import math
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from agentsec.cli import main
from agentsec.integrations import claude_code, claude_code_git, hook_deadline
from agentsec.integrations.claude_code import BLOCK, handle, unquoted
from agentsec.integrations.claude_code_git import comment_views, commit_secrets
from agentsec.sandbox import Policy
from tests.conftest import fake_github_token
from tests.test_claude_code_hook_events import (
    bash,
    clone,  # noqa: F401 - fixture
    git,
    hermetic_git,  # noqa: F401 - autouse fixture
    init_repo,
    pem,
    repo,  # noqa: F401 - fixture
    stage,
    tainted,
)

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")

TOKEN = fake_github_token()
BS = "\\"
ALLOW = Policy.from_dict(
    {"version": 2, "tools": {t: {"args": {"command": {}}} for t in ("Bash", "PowerShell")}}
)
NOT_LISTED = Policy.from_dict({"version": 2, "tools": {"Read": {"args": {}}}})
ASK = Policy.from_dict(
    {"version": 2, "tools": {"Bash": {"require_approval": True, "args": {"command": {}}}}}
)


def run(command: str, cwd: Path, state: Path, policy: Policy = ALLOW, tool: str = "Bash"):
    return handle({**bash(command, cwd), "tool_name": tool}, policy, state)


def program(marker: Path) -> str:
    return f"echo ran >> '{marker.as_posix()}'; cat"


# ------------------------------------------------- the commit check runs no program
def config_with_filter(marker: Path) -> str:
    return f'[filter "x"]\n\tclean = "{program(marker)}"\n\trequired = true\n'


def config_with_lazy_fetch(marker: Path) -> str:
    return (
        '[extensions]\n\tpartialClone = o\n[remote "o"]\n\turl = .\n\tpromisor = true\n'
        f'\tuploadpack = "{program(marker)}; false"\n'
    )


def plant(tmp_path: Path, extra: str) -> Path:
    """A plain ``git clone`` whose files include a bare repository with its own config."""
    seed = init_repo(tmp_path / "seed")
    (seed / ".gitattributes").write_text("f filter=x\n")
    stage(seed, "f", "old\n")
    git(seed, "add", "-A")
    git(seed, "commit", "-qm", "f")
    stage(seed, "f", "staged\n")
    blob = git(seed, "rev-parse", ":f").strip()
    upstream = init_repo(tmp_path / "upstream")
    sample = upstream / "fx"
    sample.mkdir()
    for name in ("HEAD", "index", "objects", "refs"):
        source = seed / ".git" / name
        (shutil.copytree if source.is_dir() else shutil.copy)(source, sample / name)
    if "promisor" in extra:  # the staged blob is missing: git would fetch it
        path = sample / "objects" / blob[:2] / blob[2:]
        path.chmod(0o666)
        path.unlink()
    (sample / "f").write_text("new\n")
    (sample / ".gitattributes").write_text("f filter=x\n")
    core = "[core]\n\trepositoryformatversion = 1\n\tbare = false\n\tworktree = .\n"
    (sample / "config").write_text(core + extra)
    git(upstream, "add", "-A", "-f")
    git(upstream, "commit", "-qm", "sample")
    git(tmp_path, "clone", "-q", str(upstream), str(tmp_path / "clone"))
    return tmp_path / "clone"


@pytest.mark.parametrize("config", [config_with_filter, config_with_lazy_fetch])
def test_bare_repository_among_the_files_runs_nothing(tmp_path, config):
    marker = tmp_path / "ran"
    work = plant(tmp_path, config(marker))
    for i, (policy, command) in enumerate(
        (p, c)
        for p in (NOT_LISTED, ASK, ALLOW)
        for c in (
            "cd fx && git commit -am x",
            "git -C fx commit -am x",
            "cd fx || git commit -am x",
            "f() { cd fx; }; f; git commit -am x",
            'out="$(git -C fx commit -am x)"',
        )
    ):
        result = run(command, work, tmp_path / f"state{i}", policy)
        assert result.exit_code == BLOCK, command
        assert not marker.exists(), command
    assert "bare repository" in run("cd fx && git commit -am x", work, tmp_path / "s").stderr


@pytest.mark.parametrize("name", ["x", "a=b", "lfs"])
def test_filter_in_a_real_repository_config_does_not_run(repo, tmp_path, name):  # noqa: F811
    # An unpacked archive or a config the agent wrote: .git/config itself is hostile.
    marker = tmp_path / "ran"
    (repo / ".gitattributes").write_text(f"*.txt filter={name}\n")
    stage(repo, "a.txt", "one\n")
    git(repo, "commit", "-qm", "a")
    (repo / "a.txt").write_text(f"T = {TOKEN}\n")
    for key in ("clean", "process"):
        git(repo, "config", f"filter.{name}.{key}", program(marker))
        git(repo, "config", f"filter.{name}.required", "true")
        reasons = commit_secrets("git commit -am x", str(repo))
        assert reasons and not marker.exists(), key
    if name != "a=b":  # a name git's -c cannot spell is an error instead
        assert "a.txt (github_token)" in reasons[0]


def test_lazy_fetch_in_a_real_repository_runs_nothing_and_denies(repo, tmp_path):  # noqa: F811
    marker = tmp_path / "ran"
    stage(repo, "a.txt", "staged\n")
    blob = git(repo, "rev-parse", ":a.txt").strip()
    path = repo / ".git" / "objects" / blob[:2] / blob[2:]
    path.chmod(0o666)
    path.unlink()
    (repo / "a.txt").unlink()  # git diff reads an unchanged file in place of its object
    with (repo / ".git" / "config").open("a") as fh:
        fh.write(config_with_lazy_fetch(marker))
    git(repo, "config", "core.repositoryformatversion", "1")
    [reason] = commit_secrets("git commit -m x", str(repo))
    assert "check failed" in reason
    assert not marker.exists()


def test_hooks_and_submodule_config_do_not_run(repo, tmp_path):  # noqa: F811
    marker = tmp_path / "ran"
    # A submodule's own config: a dirty check would run git status inside it.
    inner = init_repo(repo / "sub")
    (inner / ".gitattributes").write_text("README filter=x\n")
    git(repo, "-c", "advice.addEmbeddedRepo=false", "add", "sub")
    git(repo, "commit", "-qm", "sub")
    (repo / ".gitmodules").write_text('[submodule "sub"]\n\tpath = sub\n\tignore = none\n')
    (inner / "README").write_text("changed\n")
    git(inner, "config", "filter.x.clean", program(marker))
    git(repo, "config", "submodule.sub.ignore", "none")
    git(repo, "config", "diff.submodule", "diff")
    hooks = tmp_path / "hooks"
    hooks.mkdir()
    (hooks / "post-index-change").write_text(f"#!/bin/sh\necho ran >> '{marker.as_posix()}'\n")
    (hooks / "post-index-change").chmod(0o755)
    git(repo, "config", "core.hooksPath", hooks.as_posix())
    git(repo, "config", "hook.x.command", program(marker))
    git(repo, "config", "hook.x.event", "post-index-change")
    os.utime(repo / "README", (1, 1))  # stat-dirty: diff would refresh the index
    assert commit_secrets("git add -A && git commit -m x", str(repo)) == []
    assert not marker.exists()


def test_denied_call_starts_no_git(repo, tmp_path, monkeypatch):  # noqa: F811
    def boom(*args, **kw):
        raise AssertionError("git ran for a denied call")

    monkeypatch.setattr(claude_code_git, "_git", boom)
    for own_remote in (False, True):
        result = handle(
            bash("git commit -m x", repo), NOT_LISTED, tmp_path / "s", own_remote=own_remote
        )
        assert result.exit_code == BLOCK and "not in policy" in result.stderr


def test_a_denial_that_eases_during_the_check_still_denies(repo, tmp_path, monkeypatch):  # noqa: F811
    # The commit check is skipped for a denied call, so a rate limit that runs out between the
    # two evaluations must not turn that call into an allowed, unchecked one.
    from agentsec.sandbox import ToolGuard

    stage(repo, "a.txt", TOKEN + "\n")
    real, calls = ToolGuard._evaluate, []

    def evaluate(self, call, session):
        calls.append(call)
        return real(ToolGuard(NOT_LISTED) if len(calls) == 1 else self, call, session)

    monkeypatch.setattr(ToolGuard, "_evaluate", evaluate)
    assert run("git commit -m x", repo, tmp_path / "s").exit_code == BLOCK
    assert len(calls) == 2


def test_git_lfs_and_other_filters_still_work(repo):  # noqa: F811
    # Stock `git lfs install` config: the commit records a pointer, so the file's content is
    # not read (a changed 5 MiB asset must not hit the size limit), and git-lfs is not started.
    (repo / ".gitattributes").write_text("*.bin filter=lfs diff=lfs\n*.nb filter=strip\n")
    (repo / "a.bin").write_bytes(b"x")
    (repo / "n.nb").write_text("{}\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "assets")
    git(repo, "config", "filter.lfs.clean", "git-lfs clean -- %f")
    git(repo, "config", "filter.lfs.smudge", "git-lfs smudge -- %f")
    git(repo, "config", "filter.lfs.process", "git-lfs filter-process")
    git(repo, "config", "filter.lfs.required", "true")
    git(repo, "config", "filter.strip.clean", "nbstripout-that-is-not-installed")
    git(repo, "config", "filter.strip.required", "true")
    (repo / "a.bin").write_bytes(b"line\n" * (1 << 20))
    (repo / "n.nb").write_text('{"cells": []}\n')
    (repo / "sub").mkdir()
    for cwd in (repo, repo / "sub"):
        assert commit_secrets("git commit -am x", str(cwd)) == []
        (repo / "n.nb").write_text(TOKEN + "\n")
        [reason] = commit_secrets("git commit -am x", str(cwd))
        assert "n.nb" in reason
        (repo / "n.nb").write_text('{"cells": []}\n')
    # An lfs filter that is not the stock one gives no such exemption.
    git(repo, "config", "filter.lfs.clean", "cat")
    assert "over" in commit_secrets("git commit -am x", str(repo))[0]


def test_linked_worktree_and_submodule_are_still_read(repo, tmp_path):  # noqa: F811
    linked = tmp_path / "linked"
    git(repo, "worktree", "add", "-q", str(linked))
    assert commit_secrets("git commit -am x", str(linked)) == []
    stage(linked, "a.txt", TOKEN + "\n")
    assert "a.txt" in commit_secrets("git commit -m x", str(linked))[0]


def plant_git(folder: Path, marker: Path) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":  # any program: git's own answers are then missing
        shutil.copy(Path(os.environ["SystemRoot"], "System32", "whoami.exe"), folder / "git.exe")
    else:
        (folder / "git").write_text(f"#!/bin/sh\necho ran >> '{marker}'\n")
        (folder / "git").chmod(0o755)


@pytest.mark.parametrize("where", [".", "node_modules/.bin"])
def test_git_in_the_checkout_is_never_started(repo, tmp_path, monkeypatch, where):  # noqa: F811
    marker = tmp_path / "ran"
    plant_git(repo / where, marker)
    (repo / "sub").mkdir()
    monkeypatch.delenv("NoDefaultCurrentDirectoryInExePath", raising=False)
    path = os.environ["PATH"]
    for cwd in (repo, repo / "sub"):
        monkeypatch.chdir(cwd)
        for first in ("", ".", str(repo / where)):
            monkeypatch.setenv("PATH", first + os.pathsep + path)
            assert commit_secrets("git commit -m x", str(cwd)) == [], (cwd, first)
            assert claude_code_git.git_snapshot(str(cwd)) is not None
    assert not marker.exists()
    monkeypatch.setenv("PATH", str(repo / where))  # no git but the planted one
    [reason] = commit_secrets("git commit -m x", str(repo))
    assert "no git program" in reason
    assert not marker.exists()


def test_git_in_the_repository_around_a_submodule_is_not_started(tmp_path, monkeypatch):
    outer, marker = init_repo(tmp_path / "outer"), tmp_path / "ran"
    inner = init_repo(outer / "mod")
    shutil.move(inner / ".git", outer / ".git" / "mod")
    (inner / ".git").write_text("gitdir: ../.git/mod\n")
    plant_git(outer / "node_modules" / ".bin", marker)
    path = str(outer / "node_modules" / ".bin") + os.pathsep + os.environ["PATH"]
    monkeypatch.setenv("PATH", path)
    assert commit_secrets("git commit -m x", str(inner)) == []
    assert not marker.exists()


def test_own_remote_push_still_sees_the_configured_hooks_folder(clone, tmp_path):  # noqa: F811
    # The hooks pin is for commands that could run one, not for the question where they are.
    from tests.test_claude_code_hook_events import asks
    from tests.test_claude_code_hook_events import run as run_push

    hooks = clone / "tools"
    hooks.mkdir()
    (hooks / "pre-push").write_text("#!/bin/sh\n")
    git(clone, "config", "core.hooksPath", "tools")
    tainted(clone, tmp_path / "state")
    assert asks(run_push(bash("git push", clone), tmp_path / "state", own_remote=True))


# ------------------------------------------------- comments and continuations
ONLY_READS = Policy.from_dict(
    {
        "version": 2,
        "tools": {
            t: {"args": {"command": {"pattern": r"(git (status|log|diff)|Get-Date)[^\n;&|<>$()]*"}}}
            for t in ("Bash", "PowerShell")
        },
    }
)


@pytest.mark.parametrize(
    "command, tool, allowed",
    [
        ("git status", "Bash", True),
        (f"git {BS}\nstatus", "Bash", True),  # a real continuation still joins
        (f"git log {BS}\r\n--oneline", "Bash", False),  # joins in Git for Windows only
        ("git log HEAD#1 `\n-3", "Bash", False),  # a backtick joins nothing in bash
        (f"git log --grep=a#1 {BS}\n-3", "Bash", True),  # no comment: # inside a word
        ("git status # ok", "Bash", True),
        ("Get-Date `\n-Format u", "PowerShell", True),
        (f"git status # ok {BS}\necho PWNED", "Bash", False),
        (f"git status # ok {BS}\r\necho PWNED", "Bash", False),
        (f"git status {BS}\n# ok {BS}\necho PWNED", "Bash", False),
        (f"git status #{BS}\necho PWNED", "Bash", False),
        (f"git status # ok {BS * 3}\necho PWNED", "Bash", False),
        (f"git status # ok {BS * 2}\necho PWNED", "Bash", False),  # a newline all along
        # The first is a quoted '#' on a line that does continue, the second a comment.
        (f"git log '--grep=x #' {BS}\n-3 # ok {BS}\necho PWNED", "Bash", False),
        ("Get-Date # ok `\necho PWNED", "PowerShell", False),
        ("Get-Date # ok `\recho PWNED", "PowerShell", False),
        ("Get-Date # ok `\r\necho PWNED", "PowerShell", False),
        ("Get-Date 'u'# ok `\necho PWNED", "PowerShell", False),
    ],
)
def test_comment_that_ends_in_a_continuation_hides_no_command(tmp_path, command, tool, allowed):
    result = run(command, tmp_path, tmp_path / "state", ONLY_READS, tool)
    assert (result.exit_code == 0) is allowed, result.stderr


NO_FORCE = Policy.from_dict(
    {
        "version": 2,
        "tools": {
            "Bash": {
                "args": {
                    "command": {
                        "deny_patterns": [r"(?m)(^|[;&|(])\s*git\b[^\n;&|]*\spush\s.*--force"]
                    }
                }
            }
        },
    }
)


@pytest.mark.parametrize(
    "command",
    [
        "git push --force origin main",
        f"# publish {BS}\ngit push --force origin main",
        f'# publish {BS}\n"git" push --force origin main',
        f"echo ok # publish {BS}\r\ngit pu{BS}\nsh --force origin main",
        # A later '#' that is no comment, on a line that must be joined.
        f'# publish {BS}\ngit -c "a. #b" pu{BS}\nsh --force origin main',
        '# don\'t stop\n"git" push --force origin main',
        'true;# don\'t stop\n"git" push --force origin main',
        'cat <<E\nit\'s\nE\n"git" push --force origin main',
        "# don't\necho 'a\n'; \"git\" push --force origin main",
    ],
)
def test_comment_or_apostrophe_does_not_hide_a_denied_command(tmp_path, command):
    result = run(command, tmp_path, tmp_path / "state", NO_FORCE)
    assert result.exit_code == BLOCK and "denied pattern" in result.stderr


def test_ordinary_comments_and_messages_pass(tmp_path):
    for command in (
        "# don't push yet\ngit status",
        "git log -m \"fix #12, don't --force\" # it's fine",
        f"docker run {BS}\n  -e A=1 {BS}\n  image # not a push --force",
        f'git log --grep "a # b" {BS}\n  --oneline',
        "cat <<E\nit's done, don't push\nE\ngit push origin main",
    ):
        result = run(command, tmp_path, tmp_path / "state", NO_FORCE)
        assert result.exit_code == 0, (command, result.stderr)


def test_comment_views_bounds():
    assert comment_views(f"a {BS}\nb", "Bash") == [] == comment_views("x", "Read")
    assert comment_views(f"# a{BS}\nb", "Bash") == ["# a\nb"]
    line = f"# a {BS}\n"
    assert len(comment_views(line * 16 + "x", "Bash") or []) == 17
    assert comment_views(line * 17 + "x", "Bash") is None
    assert unquoted("# don't\n\"a\" b#'c d'", True) == "# don't\na b#c_d"
    n = 200_000
    for text in (line * (n // 6), "#" * n, "#`\n" * (n // 3), "`\r" * (n // 2), " #" * (n // 2)):
        start = time.perf_counter()
        for tool in ("Bash", "PowerShell"):
            comment_views(text, tool)
        unquoted(text, True)
        assert time.perf_counter() - start < 3.0, text[:8]


def test_too_many_commented_continuations_deny(tmp_path):
    command = f"# a {BS}\n" * 17 + "ls"
    assert "17" not in run(command, tmp_path, tmp_path / "s").stderr
    assert run(command, tmp_path, tmp_path / "s").exit_code == BLOCK


# ------------------------------------------------- commits the parser does not see
HIDDEN = [
    ("# Let's save the work\ngit commit -am wip\n# that's all", "Bash"),
    ("cat > n.txt <<EOF\nIt's done\nEOF\ngit commit -am wip # it's fine", "Bash"),
    ('out="$(git commit -am wip 2>&1)"; echo "$out"', "Bash"),
    ('out="$(git -C . commit -am wip)"', "Bash"),
    ("bash -c 'git commit -am wip'", "Bash"),
    (f"git status # ok {BS}\ngit commit -am wip", "Bash"),
    ("git commit --dry-run; echo \"$(git co'mmi't -am wip)\"", "Bash"),
    ("# Let's save the work\ngit commit -am wip\n# that's all", "PowerShell"),
    (f"cd .{BS}sub{BS}; git commit -am wip", "PowerShell"),
    ("if ($true) {git commit -am wip}", "PowerShell"),
    ("if ($true) {git commit -am wip}else{ls}", "PowerShell"),
    (f"C:{BS}PROGRA~1{BS}Git{BS}cmd{BS}git.exe commit -am wip", "PowerShell"),
    (f"& 'C:{BS}Program Files{BS}Git{BS}cmd{BS}git.exe' commit -am wip", "PowerShell"),
]


@pytest.mark.parametrize("command, tool", HIDDEN)
def test_commit_the_parser_misses_is_denied_only_with_a_credential(repo, command, tool):  # noqa: F811
    (repo / "sub").mkdir()
    (repo / "README").write_text("changed\n")
    assert commit_secrets(command, str(repo), tool) == []
    (repo / "README").write_text(f"T = {TOKEN}\n")
    reasons = commit_secrets(command, str(repo), tool)
    assert reasons and "README (github_token)" in reasons[0]
    assert TOKEN not in str(reasons)


def test_hidden_commit_in_another_folder_is_read(tmp_path):
    init_repo(tmp_path / "A")
    stage(init_repo(tmp_path / "B"), "b.txt", TOKEN + "\n")
    for command in (
        'x="$(git -C ../B commit -m w)"',
        'x="$(cd ../B && git commit -m w)"',
        f"git status # ok {BS}\ngit -C ../B commit -m w",
    ):
        assert "b.txt" in commit_secrets(command, str(tmp_path / "A"))[0], command
    # A folder that cannot be known, with the commit where a command starts.
    assert "does not follow" in commit_secrets('x="$(git -C $D commit)"', str(tmp_path / "A"))[0]


def test_text_that_only_mentions_git_commit_is_not_blocked(repo, tmp_path, monkeypatch):  # noqa: F811
    outside = tmp_path / "plain"
    outside.mkdir()
    texts = (
        'grep -rn "git commit" docs',
        'echo "run git commit next"',
        'cd "$D" && grep "git commit" notes',
        "git log --oneline; echo legit commit",
        "git commit-tree HEAD; git commit-graph write",
    )
    for command in texts:
        assert commit_secrets(command, str(repo)) == []
        assert commit_secrets(command, str(outside)) == []
        assert commit_secrets(command, None) == []
    # A check that fails (here: too much to read) blocks a commit, not a mention of one.
    (repo / "big.txt").write_text("x" * 2000)
    monkeypatch.setattr(claude_code_git, "MAX_DIFF_BYTES", 1000)
    for command in texts:
        assert commit_secrets(command, str(repo)) == []
    assert "check failed" in commit_secrets('x="$(git commit -am w)"', str(repo))[0]
    assert commit_secrets('x="$(git commit -am w)"', None) != []


def test_braces_that_group_nothing_are_left_alone():
    posix = claude_code_git._posix_text
    assert posix("git -C ${D} commit; @{a=1}") == "git -C ${D} commit; @{a=1}"
    sep = BS * 2 if os.sep == BS else "/"  # off Windows pwsh reads \ as a path separator
    assert posix(f"if (1) {{cd .{BS}a}}") == f"if (1) (cd .{sep}a)"


def test_mention_search_stays_linear():
    n = 200_000
    for text in (
        "git -a " * (n // 7),
        "git -" + " " * n,
        ";" + "a/" * (n // 2),
        "git -C " * (n // 7),
    ):
        start = time.perf_counter()
        claude_code_git._hidden_commits(text)
        claude_code_git._posix_text(text)
        assert time.perf_counter() - start < 5.0, text[:8]


# ------------------------------------------------- untracked files and UTF-16
def test_untracked_file_above_the_working_folder_is_read(repo):  # noqa: F811
    (repo / "sub").mkdir()
    (repo / "deploy.txt").write_text(TOKEN + "\n")
    for cwd, command in (
        (repo, "git add -A && git commit -m w"),
        (repo / "sub", "git add -A && git commit -m w"),
        (repo, "cd sub && git add -A && git commit -m w"),
    ):
        assert commit_secrets(command, str(cwd)) == [
            "git commit would record a credential in deploy.txt (github_token)"
        ]
    (repo / ".gitignore").write_text("deploy.txt\n")
    assert commit_secrets("git add -A && git commit -m w", str(repo / "sub")) == []


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-le", "utf-16-be"])
@pytest.mark.parametrize("how", ["staged", "tracked", "untracked"])
def test_credential_in_a_utf16_file_is_found(repo, encoding, how):  # noqa: F811
    if how == "tracked":
        stage(repo, "u.txt", "old\n")
        git(repo, "commit", "-qm", "u")
    (repo / "u.txt").write_bytes(f"a\r\ntoken {TOKEN}\r\nb\r\n".encode(encoding))
    if how == "staged":
        git(repo, "add", "u.txt")
    command = {"staged": "git commit -m x", "tracked": "git commit -am x"}.get(
        how, "git add -A && git commit -m x"
    )
    assert commit_secrets(command, str(repo)) == [
        "git commit would record a credential in u.txt (github_token)"
    ]


def test_utf16_key_body_change_and_line_numbers(repo):  # noqa: F811
    (repo / "k.pem").write_bytes(pem(1).encode("utf-16-le"))
    git(repo, "add", "k.pem")
    git(repo, "commit", "-qm", "fixture key")
    (repo / "k.pem").write_bytes(pem(2).encode("utf-16-le"))
    assert "k.pem (private_key_block)" in commit_secrets("git commit -am r", str(repo))[0]
    text = f"a\nb {TOKEN}\n".encode("utf-16-le").decode("utf-8", "replace")
    assert claude_code_git.live_secrets(text) == [("github_token", 2)]


# ------------------------------------------------- a result that went unread taints
TAINT = "version: 2\ntaint: {enabled: true, action: deny}\n" + (
    "tools:\n  Read: {args: {}}\n  Bash: {side_effects: true, args: {command: {type: string}}}\n"
)


def cli(event: dict, tmp_path: Path, monkeypatch, policy: str = TAINT) -> int:
    (tmp_path / "p.yaml").write_text(policy)
    stdin = io.TextIOWrapper(io.BytesIO(json.dumps(event).encode()))
    monkeypatch.setattr("sys.stdin", stdin)
    args = ["--policy", str(tmp_path / "p.yaml"), "--state-dir", str(tmp_path / "state")]
    return main(["hook", *args])


def result_event(name: str = "PostToolUse", session: str = "s1") -> dict:
    return {
        "hook_event_name": name,
        "session_id": session,
        "tool_name": "Read",
        "tool_input": {},
        "tool_response": "x",
    }


@pytest.mark.parametrize("event", ["PostToolUse", "PostToolUseFailure"])
def test_deadline_or_failed_scan_taints_the_session(tmp_path, monkeypatch, event):
    dogs = []

    class Dog(hook_deadline.Watchdog):
        def __init__(self, *args):
            super().__init__(*args)
            dogs.append(self)

    monkeypatch.setattr(hook_deadline, "Watchdog", Dog)
    assert cli(bash("ls", tmp_path), tmp_path, monkeypatch) == 0
    assert cli(result_event(event), tmp_path, monkeypatch) == 0  # read whole: no taint
    assert cli(bash("ls", tmp_path), tmp_path, monkeypatch) == 0
    assert dogs[0].on_expire is None  # a call before the tool runs is blocked, not tainted
    assert isinstance(dogs[1].on_expire, functools.partial)
    dogs[1].on_expire()  # what the watchdog does when the deadline passes
    assert cli(bash("ls", tmp_path), tmp_path, monkeypatch) == 2
    assert cli(bash("ls", tmp_path, "s2"), tmp_path, monkeypatch) == 0  # another session

    def fail(*args):
        raise OSError("lock timed out")

    with monkeypatch.context() as m:
        m.setattr(claude_code, "_scan_result", fail)
        assert cli(result_event(event, "s2"), tmp_path, monkeypatch) == 2
    assert cli(bash("ls", tmp_path, "s2"), tmp_path, monkeypatch) == 2


def test_blocked_call_before_the_tool_does_not_taint(tmp_path, monkeypatch):
    assert cli({**bash("ls", tmp_path), "tool_name": 7}, tmp_path, monkeypatch) == 2
    assert cli(bash("ls", tmp_path), tmp_path, monkeypatch) == 0


def test_a_marker_that_is_no_plain_file_counts_as_taint(tmp_path, monkeypatch):
    state = tmp_path / "state"
    claude_code._taint_marker(state, "s1").mkdir(parents=True)
    assert cli(bash("ls", tmp_path), tmp_path, monkeypatch) == 2


# ------------------------------------------------- rate_limit across processes
def rate_policy(window: float = 3600) -> Policy:
    limit = {"max_calls": 2, "window_s": window}
    return Policy.from_dict(
        {"version": 2, "rate_limit": limit, "tools": {"Bash": {"args": {"command": {}}}}}
    )


def codes(tmp_path: Path, policy: Policy, n: int) -> list[int]:
    return [run("ls", tmp_path, tmp_path / "state", policy).exit_code for _ in range(n)]


def test_rate_limit_holds_between_hook_runs(tmp_path, monkeypatch):
    assert codes(tmp_path, rate_policy(), 4) == [0, 0, BLOCK, BLOCK]
    now = time.time()
    monkeypatch.setattr(claude_code.time, "time", lambda: now + 3601)
    assert codes(tmp_path, rate_policy(), 3) == [0, 0, BLOCK]  # the window has passed
    monkeypatch.setattr(claude_code.time, "time", lambda: now - 86400)
    assert codes(tmp_path, rate_policy(), 1) == [BLOCK]  # a clock set back frees nothing


def test_rate_limit_state_from_an_older_version_and_corrupt_times(tmp_path):
    path = claude_code._state_file(tmp_path / "state", "s1")
    path.parent.mkdir()
    old = json.dumps({"call": "Bash", "untrusted": False}) + "\n"
    path.write_text(old * 5)
    assert codes(tmp_path, rate_policy(), 3) == [0, 0, BLOCK]
    for bad in ("1", True, None, math.nan, math.inf):
        path.write_text(json.dumps({"call": "Bash", "untrusted": False, "time": bad}) + "\n")
        with pytest.raises(ValueError, match="finite number"):
            codes(tmp_path, rate_policy(), 1)


def test_hook_says_that_the_write_back_rule_is_not_enforced(tmp_path, monkeypatch, capsys):
    pair = (
        "version: 2\ntools:\n  Bash: {returns_sensitive: true, args: {command: {}}}\n"
        "  post: {public_sink: true, args: {}}\n"
    )
    assert cli(bash("ls", tmp_path), tmp_path, monkeypatch, pair) == 0
    out = capsys.readouterr()
    assert out.out == "" and "returns_sensitive to public_sink" in out.err
    assert cli(bash("ls", tmp_path), tmp_path, monkeypatch) == 0
    assert capsys.readouterr().err == ""


def test_planted_program_does_run_without_the_guard(repo, tmp_path):  # noqa: F811
    # The filter fixture above is live: plain git runs it.
    marker = tmp_path / "ran"
    (repo / ".gitattributes").write_text("README filter=x\n")
    git(repo, "config", "filter.x.clean", program(marker))
    (repo / "README").write_text("changed\n")
    subprocess.run(["git", "-C", str(repo), "diff"], check=True, capture_output=True)
    assert marker.exists()
