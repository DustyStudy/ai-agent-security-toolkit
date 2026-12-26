"""agentsec hook, Dec 26 round 1: commits spelled with braces, globs, escapes, a PowerShell
group or a non-ASCII space, which the word splitter does not read as the shell does."""

from __future__ import annotations

import shutil
import time

import pytest

from agentsec.integrations import claude_code_git
from agentsec.integrations.claude_code_git import commit_secrets
from tests.conftest import fake_github_token
from tests.test_claude_code_hook_events import (
    hermetic_git,  # noqa: F401 - autouse fixture
    init_repo,
    repo,  # noqa: F401 - fixture
    stage,
)

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")

TOKEN = fake_github_token()

BASH = [
    "git {commit,-m,x}",
    "git {commit,} -m x",
    'git {"commit",-m,"a b"}',
    "git {-p,commit} -m x",
    "git -{p,P} {commit,-m,x}",
    "git -c {a.b=c,commit} log -m x",
    "git comm{i..i}t -m x",
    "git {{commit,-m},x}",
    "git commi? -m x",
    "git c*t -m x",
    "git comm[i]t -m x",
    "git -C . commi? -m x",
    "{git,commit,-m,x}",
    "{git,-p} commit -m x",
    "/usr/bin/gi? commit -m x",
    "sudo /usr/bin/g[i]t {commit,-m,x}",
    r"git $'\x63ommit' -m x",
    r"git $'\143ommit' -m x",
    r"git $'\u0063ommit' -m x",
    r"git $'\U00000063ommit' -m x",
    r"git $'\x{63}ommit' -m x",
    r"git com$'\x6d'it -m x",
    r"git $'commit\0junk' -m x",
    r"$'\x67it' commit -m x",
    r"$'\x67it' $'\x63ommit' -m x",
    r"bash -c $'git\x20commit -m x'",
    r"bash -c $'true\ngit commit -m x'",
    'bash -c "git {commit,-m,x}"',
    'echo "$(git {commit,-m,x})"',
    "true && git {commit,-m,x}",
    "git status; git commi? -m x",
    # No escape to bash here, so the text as written counts too.
    r"echo '$'; git \commit -m 'x'",
]
POWERSHELL = [
    "git\u00a0commit -m x",
    "git\u2003commit -m x",
    "git\u3000commit -m x",
    "git\x0bcommit -m x",
    "git\u0085commit -m x",
    "git ('commit') -m x",
    'git ("com"+"mit") -m x',
    "git -c a.b=c ('{0}mit' -f 'com') -m x",
    "& git\u00a0('commit') -m x",
    'git "`u{63}ommit" -m x',
    "git comm[i]t -m x",
]
CASES = [("Bash", c) for c in BASH] + [("PowerShell", c) for c in POWERSHELL]


@pytest.mark.parametrize("tool, command", CASES)
def test_commit_the_parser_cannot_read_is_denied_only_with_a_credential(
    repo,  # noqa: F811
    tool,
    command,
):
    stage(repo, "k.txt", "ok\n")
    assert commit_secrets(command, str(repo), tool) == []
    stage(repo, "k.txt", f"token = {TOKEN}\n")
    assert any("k.txt" in r for r in commit_secrets(command, str(repo), tool))


def test_unread_spelling_in_another_folder_is_checked(tmp_path):
    here, other = init_repo(tmp_path / "here"), init_repo(tmp_path / "other")
    stage(other, "k.txt", f"token = {TOKEN}\n")
    for command in ("git -C ../other {commit,-m,x}", "cd ../other && git {commit,-m,x}"):
        assert any("k.txt" in r for r in commit_secrets(command, str(here))), command


@pytest.mark.parametrize(
    "tool, command",
    [
        ("Bash", "git status"),
        ("Bash", "git stash drop stash@{0}"),
        ("Bash", "git log HEAD@{1}"),
        ("Bash", "git show HEAD^{tree}"),
        ("Bash", "git show 'HEAD^{/fix commit}'"),
        ("Bash", "git log --grep 'fix {a,b} commit*'"),
        ("Bash", "git log --grep='git {commit,x}'"),
        ("Bash", "git add src/{a,b}.py *.md"),
        ("Bash", "git diff -- *.py"),
        ("Bash", "git s* --short"),
        ("Bash", "ls *.py {a,b} && git tag"),
        ("Bash", "echo 'run git {commit,-m,x}'"),
        ("Bash", "for f in g*; do echo $f; done"),
        ("Bash", "cat <<EOF\nit's *\nEOF"),
        ("Bash", "awk '{print $1}' f*"),
        ("Bash", r"printf $'a\tb\n'"),
        ("PowerShell", "git status | % { $_ }"),
        ("PowerShell", "git add (Get-ChildItem *.py)"),
        ("PowerShell", "git log --grep 'git (x)'"),
        ("PowerShell", "Write-Output (git status)"),
        ("PowerShell", "git\u00a0status"),
    ],
)
def test_commands_that_are_no_commit_start_no_git(repo, monkeypatch, tool, command):  # noqa: F811
    def boom(*args, **kw):
        raise AssertionError("git started")

    monkeypatch.setattr(claude_code_git, "_git", boom)
    assert commit_secrets(command, str(repo), tool) == []


def test_message_with_braces_or_escapes_reads_only_the_index_once(repo, monkeypatch):  # noqa: F811
    (repo / "untracked.txt").write_text(f"token = {TOKEN}\n")  # what an over-scan would find
    stage(repo, "a.txt", "ok\n")
    checked = []
    check = claude_code_git._check_folder
    monkeypatch.setattr(claude_code_git, "_check_folder", lambda *a: checked.append(a) or check(*a))
    for command in (
        'git commit -m "fix {a,b} handling, git {x,y} and (z)"',
        "git commit -m 'glob *.py [a-z]?'",
        r"git commit -m $'subject\n\nbody'",
    ):
        checked.clear()
        assert commit_secrets(command, str(repo)) == [], command
        assert len(checked) == 1, command
    reasons = commit_secrets(rf"git commit -m $'a\n{TOKEN}'", str(repo))
    assert len(reasons) == 1 and "-m #1" in reasons[0]


def test_unread_words_stay_linear():
    n = 100_000
    for text in (
        "git " + "{" * n,
        "git " + "{," * n,
        "git " + "*?" * n,
        "git " + "[" * n,
        "g* " * (n // 10),
        "{git," * (n // 10),
        "$'" * n,
        "$'" + r"\x63" * n,
        "$'\\" * n,
        "git {,}" * (n // 10),
    ):
        start = time.perf_counter()
        for tool in ("Bash", "PowerShell"):
            commit_secrets(text, None, tool)
        assert time.perf_counter() - start < 6.0, text[:12]
