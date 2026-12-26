"""agentsec hook, second review round of the Dec 25 fixes: newlines a shell keeps, filter names
that cannot be switched off, git from the session's project, commits hidden in quotes."""

from __future__ import annotations

import os
import shutil
import time
from pathlib import Path

import pytest

from agentsec.integrations import claude_code_git
from agentsec.integrations.claude_code import BLOCK
from agentsec.integrations.claude_code_git import comment_views, commit_secrets, git_snapshot
from agentsec.sandbox import Policy
from tests.conftest import fake_github_token
from tests.test_claude_code_hook_events import (
    asks,
    bash,
    clone,  # noqa: F401 - fixture
    git,
    hermetic_git,  # noqa: F401 - autouse fixture
    init_repo,
    repo,  # noqa: F401 - fixture
    stage,
    tainted,
)
from tests.test_claude_code_hook_events import run as run_push
from tests.test_secfix_dec25_hook import NO_FORCE, plant_git, program, run

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")

TOKEN = fake_github_token()
BS = "\\"
DQ = '"'
DASHES = "\u2013\u2014\u2015"


def only(pattern: str) -> Policy:
    args = {"args": {"command": {"pattern": pattern}}}
    return Policy.from_dict({"version": 2, "tools": {"Bash": args, "PowerShell": args}})


# ------------------------------------------------- a newline that a shell keeps
PS_READS = only(r"(Get-Date|cmd /c echo)[^\n;&|<>()$]*")


@pytest.mark.parametrize("newline", ["\n", "\r\n", "\r"])
@pytest.mark.parametrize(
    "token", ["--%", f"{DASHES[0]}{DASHES[0]}%", f"-{DASHES[1]}%", f"{DASHES[2]}-%"]
)
def test_backtick_after_stop_parsing_joins_nothing(tmp_path, newline, token):
    command = f"cmd /c echo ok {token} a `{newline}Write-Output PWNED"
    result = run(command, tmp_path, tmp_path / "s", PS_READS, "PowerShell")
    assert result.exit_code == BLOCK and "required pattern" in result.stderr


def test_stop_parsing_split_over_lines_and_for_deny_patterns(tmp_path):
    split = "cmd /c echo ok --`\n% a `\nWrite-Output PWNED"
    assert run(split, tmp_path, tmp_path / "s", PS_READS, "PowerShell").exit_code == BLOCK
    deny = {"command": {"deny_patterns": [r"(?m)^\s*git push --force"]}}
    policy = Policy.from_dict({"version": 2, "tools": {"PowerShell": {"args": deny}}})
    command = "cmd /c echo --% a `\ngit push --force origin main"
    assert run(command, tmp_path, tmp_path / "s", policy, "PowerShell").exit_code == BLOCK
    # Without the token the backtick does join.
    joined = "Get-Date `\n-Format u"
    assert run(joined, tmp_path, tmp_path / "s", PS_READS, "PowerShell").exit_code == 0


def test_backslash_crlf_is_read_both_ways(tmp_path):
    # Only Git for Windows' bash joins it: elsewhere the backslash escapes the CR and the
    # newline ends the command.
    reads = only(r"git (status|log|diff)[^\n;&|<>`$()]*")
    for command in (
        f"git status {BS}\r\necho PWNED",
        f"git log {BS}\n--oneline {BS}\r\necho PWNED",
        f"git status {BS * 3}\r\necho PWNED",
    ):
        assert run(command, tmp_path, tmp_path / "s", reads).exit_code == BLOCK, command
    assert run(f"git log {BS}\n--oneline", tmp_path, tmp_path / "s", reads).exit_code == 0
    command = f"echo a {BS}\r\ngit push --force origin main"
    assert run(command, tmp_path, tmp_path / "s", NO_FORCE).exit_code == BLOCK
    # Where it does join, the word it splits is still read whole.
    command = f"git pu{BS}\r\nsh --force origin main"
    assert run(command, tmp_path, tmp_path / "s", NO_FORCE).exit_code == BLOCK


GH = only(r"gh (pr|issue) [^\n;&|<>`$()]*")


@pytest.mark.parametrize(
    "command, allowed",
    [
        (f'gh pr create --title "Fix #12" {BS}\n  --body "see #12"', True),
        (f"gh pr create --title 'Fix #12' {BS}\n  --body 'a # b' {BS}\n --draft", True),
        (f'gh pr create --title "a {BS}" # b" {BS}\n --draft', True),
        (f'gh pr create --title "Fix #12" # x {BS}\necho PWNED', False),
        (f"gh pr view # don't {BS}\necho PWNED 'x'", False),
        (f'gh pr view {BS}" # " {BS}\necho PWNED "x"', False),
        (f"gh pr view # it's\ngh pr view ' # ' {BS}\necho PWNED", False),
        # A quote that may not be one: bash reads the '#' after the inner string as a comment.
        (f'gh pr view "$(gh pr view "x" # " {BS}\necho PWNED)"', False),
        (f"gh pr view <<E\n' # {BS}\nE\necho PWNED '", False),
    ],
)
def test_quoted_number_sign_before_a_continuation(tmp_path, command, allowed):
    result = run(command, tmp_path, tmp_path / "s", GH)
    assert (result.exit_code == 0) is allowed, result.stderr


def test_a_quoted_number_sign_makes_no_view_only_where_quotes_are_certain():
    assert comment_views(f'a "x # y" {BS}\nb', "Bash") == []
    for unsure in (f'a "$x # y" {BS}\nb', f'a "`x` # y" {BS}\nb', f"cat <<E\n' # y' {BS}\nb"):
        assert comment_views(unsure, "Bash"), unsure
    assert comment_views(f"a{BS}\n#'x # y' {BS}\nb", "Bash")
    n = 200_000
    for text in ("'" * n, '"' * n, "\"'" * (n // 2), '"' + BS * n, "'#" * (n // 2), "a " * n + "'"):
        start = time.perf_counter()
        comment_views(text + f" # {BS}\nx", "Bash")
        assert time.perf_counter() - start < 3.0, text[:8]


@pytest.mark.parametrize(
    "command",
    [
        '"git" push --force origin main',
        'cat <<EOF\nIt\'s\nEOF\n"git" push --force origin main',
        "cat <<EOF\nIt's\nEOF\necho 'a\nb'; \"git\" push --force origin main",
        f"cat <<EOF\nIt's\nEOF\necho 'a\nb'; g{BS}it push --force origin main",
    ],
)
def test_here_doc_and_a_two_line_string_do_not_hide_a_denied_command(tmp_path, command):
    result = run(command, tmp_path, tmp_path / "s", NO_FORCE)
    assert result.exit_code == BLOCK and "denied pattern" in result.stderr


# ------------------------------------------------- the commit check runs no program
@pytest.mark.parametrize("name", [b"x\xff", b"\xe9", "\u00e9".encode(), "\ufffd".encode()])
def test_filter_name_that_cannot_be_spelled_does_not_run(repo, tmp_path, name):  # noqa: F811
    marker = tmp_path / "ran"
    stage(repo, "a.txt", "one\n")
    git(repo, "commit", "-qm", "a")
    (repo / ".gitattributes").write_bytes(b"*.txt filter=" + name + b"\n")
    with (repo / ".git" / "config").open("ab") as fh:
        fh.write(b'[filter "' + name + b'"]\n\tclean = "' + program(marker).encode() + b'"\n')
    (repo / "a.txt").write_text("two\n")
    [reason] = commit_secrets("git commit -am x", str(repo))
    assert "cannot be switched off" in reason
    assert not marker.exists()


def on_path(monkeypatch, folder: Path) -> None:
    monkeypatch.setenv("PATH", str(folder) + os.pathsep + os.environ["PATH"])


def test_git_of_the_session_project_is_not_started_for_another_folder(tmp_path, monkeypatch):
    marker = tmp_path / "ran"
    proj, other = init_repo(tmp_path / "proj"), init_repo(tmp_path / "other")
    init_repo(proj / "nested")
    plant_git(proj / "node_modules" / ".bin", marker)
    on_path(monkeypatch, proj / "node_modules" / ".bin")
    for command, cwd in (
        ("git commit -m x", proj),
        ("cd ../other && git commit -m x", proj),
        ("git -C ../other commit -m x", proj),
        ('out="$(git -C ../other commit -m x)"', proj),
        ("git commit -m x", proj / "nested"),  # a clone inside the project
        ("cd nested && git commit -m x", proj),
    ):
        assert commit_secrets(command, str(cwd)) == [], command
        assert not marker.exists(), command
    assert git_snapshot(str(proj / "nested")) is not None
    # A session that moved out of its project in an earlier call.
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(proj))
    assert commit_secrets("git commit -m x", str(other)) == []
    assert not marker.exists()


def test_git_of_a_project_that_is_no_repository_is_not_started(tmp_path, monkeypatch):
    marker = tmp_path / "ran"
    plain = tmp_path / "plain"
    init_repo(plain / "app")
    plant_git(plain / "node_modules" / ".bin", marker)
    on_path(monkeypatch, plain / "node_modules" / ".bin")
    assert commit_secrets("cd app && git commit -m x", str(plain)) == []
    assert commit_secrets("git -C ../plain/app commit -m x", str(plain)) == []
    assert not marker.exists()


def test_git_installed_in_the_home_folder_still_works(tmp_path, monkeypatch):
    # Not a project: scoop, ~/.local/bin, or a session started in / or the home folder.
    home = tmp_path / "home"
    init_repo(home)  # dotfiles kept in a repository at the top of the home folder
    work = init_repo(home / "src" / "work")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    roots = claude_code_git._git_roots([str(work)], [])
    assert [os.path.normcase(r) for r in roots] == [os.path.normcase(os.path.realpath(work))]
    assert claude_code_git._git_roots([str(tmp_path), str(tmp_path.anchor)], []) == []
    # A folder the command only visits is no project: cd /usr && ls; git commit.
    (tmp_path / "usr").mkdir()
    assert claude_code_git._git_roots([], [str(tmp_path / "usr")]) == []


# ------------------------------------------------- a check that fails keeps what it found
SHAPES = [
    "bash -c 'git commit -am w'",
    "bash -lc 'git commit -am w'",
    'bash -c "git commit -am w"',
    "bash -c 'time git commit -am w'",
    "bash -c 'if true; then git commit -am w; fi'",
    "bash -c 'sudo -u me git commit -am w'",
    "eval 'git commit -am w'",
    "git submodule foreach 'git commit -am w'",
    'out="$(GIT_EDITOR=true git commit -am w 2>&1)"',
    'out="$(GIT_EDITOR="a b" git commit -am w 2>&1)"',
    'out="$(env A=b /usr/bin/git commit -am w)"',
    'out="$(sudo "git" commit -am w)"',
    'out="$(git commit -am w)"',
]


@pytest.mark.parametrize("command", SHAPES)
def test_hidden_commit_with_too_much_untracked_is_denied(repo, monkeypatch, command):  # noqa: F811
    monkeypatch.setattr(claude_code_git, "MAX_DIFF_BYTES", 2000)
    (repo / "big.txt").write_text("x" * 5000)
    [reason] = commit_secrets(command, str(repo))  # nothing found, but not all of it was read
    assert "over 2000 bytes" in reason
    (repo / "README").write_text(f"T = {TOKEN}\n")
    reasons = commit_secrets(command, str(repo))
    assert "README (github_token)" in reasons[0] and "over 2000 bytes" in reasons[-1]


def test_finding_survives_a_failed_step_even_for_a_mere_mention(repo, monkeypatch):  # noqa: F811
    monkeypatch.setattr(claude_code_git, "MAX_DIFF_BYTES", 2000)
    (repo / "big.txt").write_text("x" * 5000)
    mention = 'echo "run git commit next"'
    assert commit_secrets(mention, str(repo)) == []
    (repo / "z.txt").write_text(TOKEN + "\n")  # after the file that is too large
    assert "z.txt" in commit_secrets(mention, str(repo))[0]
    (repo / "z.txt").unlink()
    (repo / "README").write_text(TOKEN + "\n")
    assert "README" in commit_secrets(mention, str(repo))[0]
    # The staged diff is found even when the worktree diff is over the limit.
    git(repo, "add", "README")
    (repo / "README").write_text("y\n" * 3000)
    reasons = commit_secrets("git commit -am x", str(repo))
    assert "README (github_token)" in reasons[0] and "over 2000 bytes" in reasons[1]


# ------------------------------------------------- git commands that commit nothing
READ_ONLY = [
    'git commit -m "Fix the git commit hook"',
    "git commit -m 'Fix the git commit hook; git commit now'",
    "git --no-pager log --grep commit",
    "git -C . log --oneline -- commit",
    'git --no-pager show HEAD -- "commit message.txt"',
    'git log --grep "git commit"',
    'git -C "$PWD" log --grep commit',
    'git -C "$(git rev-parse --show-toplevel)" log -- commit',
]


@pytest.mark.parametrize("command", READ_ONLY)
def test_text_of_a_read_git_command_is_no_hidden_commit(repo, monkeypatch, command):  # noqa: F811
    monkeypatch.setattr(claude_code_git, "MAX_DIFF_BYTES", 2000)
    (repo / "scratch.env").write_text(TOKEN + "\n")  # neither command stages it
    assert commit_secrets(command, str(repo)) == []
    (repo / "big.txt").write_text("x" * 5000)
    assert commit_secrets(command, str(repo)) == []
    if "log" not in command and "show" not in command:
        stage(repo, "a.txt", TOKEN + "\n")
        assert "a.txt" in commit_secrets(command, str(repo))[0]


def test_message_with_a_number_sign_does_not_need_the_untracked_files(repo, monkeypatch):  # noqa: F811
    monkeypatch.setattr(claude_code_git, "MAX_DIFF_BYTES", 2000)
    (repo / "big.txt").write_text("x" * 5000)
    for command in (
        'git commit -m "Fix #12 in the git commit hook"',
        "git commit -m \"$(cat <<'EOF'\nFix the git commit hook\n\nIt's done.\nIt's ok.\nEOF\n)\"",
    ):
        assert commit_secrets(command, str(repo)) == [], command


@pytest.mark.parametrize(
    "command, tool",
    [
        # Each ends a string or a comment where the parser does not.
        ("git log # it's\ngit commit -am w # that's", "Bash"),
        ("git log # it's\nsudo git commit -am w # that's", "Bash"),
        ("git log <<E\nit's\nE\ngit commit -am w # it's", "Bash"),
        (f"git log $'a{BS}'' ; git commit -am w; echo {DQ}'{DQ} #{DQ}", "Bash"),
        ("eval git log '; git commit -am w'", "Bash"),
        ('git -c x="$(git commit -am w)" commit --allow-empty -m x', "Bash"),
        ("git commit --allow-empty -m 'x'; bash -c 'git commit -am w'", "Bash"),
        (f'git log "a" {BS}\r\ngit commit -am w', "Bash"),
        ('git log "x`"" ; git commit -am w; echo "y`""', "PowerShell"),
        ('git --% log "\ngit commit -am w\necho "', "PowerShell"),
        ("git log \u201ca' \u201d ; git commit -am w; echo \u201cb'\u201d", "PowerShell"),
        ("cmd --% a `\ngit commit -am w", "PowerShell"),
        ('git commit -m "$(git commit -am w)"', "Bash"),
        ('git log "$(git commit -am w)"', "Bash"),
        ("git rebase -x 'git commit -am w' HEAD", "Bash"),
        ("git -c alias.ci='!git commit -am w' ci", "Bash"),
    ],
)
def test_commit_behind_a_read_git_command_is_still_found(repo, command, tool):  # noqa: F811
    (repo / "README").write_text(TOKEN + "\n")
    assert any("README" in r for r in commit_secrets(command, str(repo), tool))


# ------------------------------------------------- the folder of a hidden commit
@pytest.mark.parametrize(
    "command",
    [
        'out="$(git -C "../my dir" commit -am w 2>&1)"; echo "$out"',
        "bash -c 'git -C \"../my dir\" commit -am w'",
        f'bash -c "git -C {BS}"../my dir{BS}" commit -am w"',
        f'out="$(git -C ../my{BS} dir commit -am w)"',
        'out="$(git -C .. -C "my dir" commit -am w)"',
        'out="$(git -C"../my dir" commit -am w)"',
        'bash -c \'"git" -C "../my dir" commit -am w\'',
    ],
)
def test_quoted_folder_of_a_hidden_commit_is_read(tmp_path, command):
    here, there = init_repo(tmp_path / "here"), init_repo(tmp_path / "my dir")
    assert commit_secrets(command, str(here)) == []
    (there / "README").write_text(TOKEN + "\n")
    assert "README" in commit_secrets(command, str(here))[0]


@pytest.mark.parametrize(
    "command",
    [
        'n=ther; out="$(git -C ../o$n commit -am w 2>&1)"',
        'n=ther; out="$(cd ../o$n && git commit -am w 2>&1)"',
        'n=ther; out="$(cd ../o${n} && git commit -am w 2>&1)"',
        'out="$(cd ../oth* && git commit -am w)"',
        'out="$(cd ../o`echo ther` && git commit -am w)"',
        'out="$(git -C ../o`echo ther` commit -am w)"',
        'out="$(git -C ../nowhere commit -am w)"',
        'out="$(git -C "../no where" commit -am w)"',
        'out="$(git --git-dir=../other/.git --work-tree=../other commit -am w)"',
        'out="$(env -C ../other git commit -am w)"',
        'out="$(git -C "$(cd "$(dirname "$0")" && pwd)" commit -am w)"',
        "git -C $(cd $(dirname $0) && pwd) commit -am w",
    ],
)
def test_unknown_folder_of_a_hidden_commit_denies(tmp_path, command):
    here = init_repo(tmp_path / "here")
    init_repo(tmp_path / "other")
    assert "does not follow" in commit_secrets(command, str(here))[0]


# ------------------------------------------------- counted by place, not by number
@pytest.mark.parametrize(
    "command",
    [
        'out="$(git -c user.name="A & B" commit -am x)"',
        "out=\"$(git -c user.name='A; B' commit -am x)\"",
        'out="$(git'
        + "".join(f' -c user.k{i}="value number {i}"' for i in range(12))
        + ' commit -am wip)"',
        'out="$(git' + " -c a.b=" + "x" * 5000 + ' commit -am wip)"',
        'git 2>/dev/null commit --allow-empty -m x; out="$(git commit -am wip)"',
        'git -c user.name="A & B" commit --allow-empty -m x; out="$(git commit -am wip 2>&1)"',
        'out="$(git -c user.name="A\nB" commit -am x)"',
        'out="$(git 2>/dev/null commit -am wip)"',
        'out="$(git 2>&1 commit -am wip)"',
        f'out="$(g{BS}it c{BS}ommit -am wip)"',
        "out=\"$(g''it co''mmit -am wip)\"",
        'out="$(/usr/lib/git-core/git-commit -am wip)"',
        "git status; " * 1100 + 'out="$(git commit -am wip)"',
    ],
)
def test_no_spelling_or_second_commit_cancels_a_hidden_one(repo, command):  # noqa: F811
    assert commit_secrets(command, str(repo)) == []
    (repo / "README").write_text(TOKEN + "\n")
    assert "README" in commit_secrets(command, str(repo))[0]


def test_hidden_commit_search_stays_linear():
    n = 200_000
    for text in (
        "git -a " * (n // 7),
        "git -" + " " * n,
        ";" + "a/" * (n // 2) + "git commit",
        "git -C " * (n // 7),
        'git "' * (n // 5),
        "git '\"" * (n // 6),
        "git -C $(" * (n // 9),
        " " * n + "git commit",
        "git " + BS * n,
    ):
        start = time.perf_counter()
        claude_code_git._hidden_commits(text)
        assert time.perf_counter() - start < 5.0, text[:8]


def test_push_with_a_crlf_continuation_is_not_exempt(clone, tmp_path):  # noqa: F811
    state = tmp_path / "state"
    tainted(clone, state)
    plain = run_push(bash("git push origin main", clone), state, own_remote=True)
    assert (plain.exit_code, plain.stdout) == (0, "")
    command = f"git push {BS}\r\norigin main"  # where it does not join, origin is a program
    assert asks(run_push(bash(command, clone), state, own_remote=True))


# ------------------------------------------------- Git LFS
def lfs(repo: Path, skip: str = "") -> None:  # noqa: F811
    (repo / ".gitattributes").write_text("*.bin filter=lfs diff=lfs\n")
    (repo / "a.bin").write_bytes(b"x")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "assets")
    git(repo, "config", "filter.lfs.clean", "git-lfs clean -- %f")
    git(repo, "config", "filter.lfs.smudge", f"git-lfs smudge{skip} -- %f")
    git(repo, "config", "filter.lfs.process", f"git-lfs filter-process{skip}")
    git(repo, "config", "filter.lfs.required", "true")


def test_lfs_with_skip_smudge_is_left_out(repo, monkeypatch):  # noqa: F811
    monkeypatch.setattr(claude_code_git, "MAX_DIFF_BYTES", 2000)
    lfs(repo, " --skip")
    (repo / "a.bin").write_bytes(b"line\n" * 1000)
    assert commit_secrets("git commit -am x", str(repo)) == []


@pytest.mark.parametrize(
    "command",
    [
        "git -c filter.lfs.required=false -c filter.lfs.process= -c filter.lfs.clean= commit -qam x",
        "git -c fil''ter.lfs.clean= commit -am x",
        "git --config-env=filter.lfs.clean=X commit -am x",
        "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=filter.lfs.clean git commit -am x",
        "git config filter.lfs.clean cat && git commit -am x",
        "git lfs uninstall --local && git commit -am x",
        "git --attr-source=4b825dc642cb6eb9a060e54bf8d69288fbee4904 commit -am x",
        "git -c include.path=x commit -am x",
        'git -c "$o" commit -am x',
    ],
)
def test_lfs_file_is_read_when_the_command_changes_the_filter(repo, command):  # noqa: F811
    lfs(repo)
    (repo / "a.bin").write_text(TOKEN + "\n")
    assert commit_secrets("git commit -am x", str(repo)) == []  # only a pointer is recorded
    assert commit_secrets(command, str(repo)) != []
