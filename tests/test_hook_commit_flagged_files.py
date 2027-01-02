"""agentsec hook, commit check: tracked files with the assume-unchanged or skip-worktree bit,
which git diff takes for unmodified, and the short options -S and -u with a value attached."""

from __future__ import annotations

import shutil
import subprocess
import sys

import pytest

from agentsec.integrations import claude_code_git
from agentsec.integrations.claude_code_git import _commit_args, commit_secrets
from tests.conftest import fake_github_token
from tests.test_claude_code_hook_events import (
    git,
    hermetic_git,  # noqa: F401 - autouse fixture
    init_repo,
    stage,
)

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")

TOKEN = fake_github_token()
AU, SW = "--assume-unchanged", "--skip-worktree"
KEY = "-S" + "0123456789" + "ABDEAC"  # its C looks like the option that takes the next word


@pytest.fixture
def flagged(tmp_path):
    """A repository whose tracked conf/a.txt holds a local token under the given bits, beside
    an ordinary change to b.txt."""

    def make(*bits: str, text: str = f"x\nkey = {TOKEN}\n"):
        root = tmp_path / "flagged"
        init_repo(root)
        (root / "conf").mkdir()
        stage(root, "conf/a.txt", "x\n")
        stage(root, "b.txt", "x\n")
        git(root, "commit", "-qm", "files")
        for bit in bits:
            git(root, "update-index", bit, "conf/a.txt")
        (root / "conf" / "a.txt").write_text(text, "utf-8")
        (root / "b.txt").write_text("x\nmore\n", "utf-8")
        return root

    return make


@pytest.mark.parametrize(
    ("bit", "command"),
    [
        (AU, "git commit -m x conf/a.txt"),
        (AU, "git commit -m x ."),
        (AU, "git commit -m x -- conf"),
        (AU, "git commit -o conf/a.txt -m x"),
        (AU, "git commit -im x conf/a.txt"),
        (AU, "git commit -m x --pathspec-from-file=list"),
        (AU, "git add b.txt && git commit -m x conf/a.txt"),
        (AU, "git update-index --no-assume-unchanged conf/a.txt && git commit -am x"),
        (AU, "git update-index --really-refresh; git commit -am x"),
        (AU, "git rm -q --cached conf/a.txt && git add conf/a.txt && git commit -m x"),
        (AU, "git rm -rq 'a;b' conf --cach; git add . && git commit -m x"),
        (AU, "git add --renormalize . && git commit -m x"),
        (AU, "git stage --renormalize . && git commit -m x"),
        (AU, "/usr/lib/git-core/git-update-index --really-refresh; git commit -am x"),
        (AU, "bash -c 'git update-index --really-refresh; git commit -am x'"),
        # A commit the parser does not place, or whose path it does not see.
        (AU, "bash -c 'git commit -m x conf/a.txt'"),
        (AU, "bash -c 'git commit -m '\\''x y'\\'' conf/a.txt'"),
        (AU, 'bash -c "git commit -m \\"x y\\" conf/a.txt"'),
        (AU, 'echo "$(git commit -m x conf/a.txt)"'),
        (AU, 'echo "$(git commit -m "x y" conf/a.txt)"'),
        (AU, "bash -c 'git-commit -m x conf/a.txt'"),
        (AU, "bash -c 'echo conf/a.txt | xargs git commit -m x'"),
        (AU, "echo conf/a.txt | xargs git commit -m x"),
        (AU, "echo commit -m x conf/a.txt | xargs git"),
        (AU, "git $(echo commit) -m x conf/a.txt"),
        (AU, "git {commit,-m,x,conf/a.txt}"),
        (AU, "git commit -m x conf/a.txt # don't"),
        # No comment, redirection or here-doc body ends the arguments too early.
        (AU, "git commit -m x '#1' conf/a.txt"),
        (AU, "git commit -m x \\#1 conf/a.txt"),
        (AU, "git commit -m x *> /dev/null"),
        (AU, "git commit -m x 2>/dev/null conf/a.txt"),
        (AU, "git commit -F - <<'EOF' conf/a.txt\nx\nEOF"),
        (AU, 'git commit -m "$(cat <<\'EOF\'\nfix "a b" c\nEOF\n)" conf/a.txt'),
        (SW, "git update-index --no-skip-worktree conf/a.txt && git commit -am x"),
        (SW, "git up''date-index --no-skip-worktree conf/a.txt && git commit -am x"),
        (SW, r"git $'\x75pdate-index' --no-skip-worktree conf/a.txt && git commit -am x"),
        (AU, 'git commit -m "$(git update-index --really-refresh)x" -a'),
        (SW, "git sparse-checkout disable; git commit -am x"),
        (SW, "git read-tree HEAD && git commit -am x"),
        (SW, "rm .git/index; git add . && git commit -m x"),
        (SW, 'echo "$(git update-index --no-skip-worktree conf/a.txt; git commit -am x)"'),
    ],
)
def test_a_flagged_file_the_commit_may_take_is_read(flagged, bit, command):
    root = flagged(bit)
    [reason] = commit_secrets(command, str(root))
    assert "conf/a.txt (github_token)" in reason
    assert TOKEN not in reason
    # Also from a subfolder: the whole index is listed.
    (root / "sub").mkdir()
    if command.startswith("git update-index"):
        assert commit_secrets(command, str(root / "sub"))


@pytest.mark.parametrize("bit", [AU, SW])
@pytest.mark.parametrize(
    "command",
    [
        "git commit -am x",
        "git add b.txt && git commit -m x",
        "git add -A && git commit -m x",
        "git commit -qa -m x",
        "git diff --cached; git commit -am x",
        "rm -f old.log .git/index.lock && git add b.txt && git commit -m x",
        "git rm -q old.txt; git add b.txt && git commit -m x",
        "git add --chmod=+x b.txt && git commit -m x",
        "git add b.txt && git commit -m 'explain git update-index and git rm --cached'",
        "bash -c 'git add b.txt && git commit -m x'",
        'bash -c "git add b.txt && git commit -m \\"x y\\""',
        "bash -c 'git add b.txt && git commit -m '\\''x y'\\'' -q'",
        "git commit -m x && git push",
        "git add b.txt && git commit -m 'x' # done",
        "git add b.txt && git commit -m 'x' # don't forget -- a b",
        "git add b.txt && git commit -m x > /dev/null 2>&1 # done",
        'git add b.txt && git commit -m "$(cat <<\'EOF\'\nfix "a b" c\n\nIt isn\'t d\nEOF\n)"',
        'bash t.sh; git commit -m "$(cat <<\'EOF\'\nfix "a b" c\nEOF\n)"',
        "git add b.txt && git commit -F - <<'EOF'\nDon't do this\nEOF",
        "git diff --name-only | xargs git add && git commit -m x",
    ],
)
def test_an_unrelated_commit_beside_a_local_secret_is_allowed(flagged, bit, command):
    assert commit_secrets(command, str(flagged(bit))) == []


@pytest.mark.parametrize(
    ("tail", "denied"),
    [
        ("*> $null", False),
        ("*>&1 | Out-Null", False),
        ("2>&1 # done", False),
        ("<# a note #>", False),
        ("-m @'\nIt isn't what we don't want\n'@", False),
        ('-m @"\nfix "a b" c\n"@', False),
        ("*", True),
        ("* > $null", True),
        ("*> $null conf/a.txt", True),
        ("<# a note #> conf/a.txt", True),
        ("<##> conf/a.txt", True),
        ("-m @'\nIt isn't what we don't want\n'@ conf/a.txt", True),
    ],
)
def test_a_powershell_tail_is_no_path(flagged, tail, denied):
    command = f"git add b.txt; git commit -m x {tail}"
    assert bool(commit_secrets(command, str(flagged(AU)), "PowerShell")) is denied


def test_a_path_commit_in_another_repository_is_allowed(flagged, tmp_path):
    root = flagged(AU)
    other = init_repo(tmp_path / "other")
    assert commit_secrets("git -C ../other commit -m x README", str(root)) == []
    # The hook may misread which folder a cd leads to.
    for command in (
        "cd ../other || git commit -m x conf/a.txt",
        "git -C ../flagged commit -m x conf/a.txt",
    ):
        assert commit_secrets(command, str(root)), command
    assert commit_secrets("git -C ../flagged commit -m x .", str(other))


@pytest.mark.parametrize("end", ["\n", "\r\n"])
def test_an_unchanged_marked_file_does_not_use_up_the_limit(flagged, monkeypatch, end):
    monkeypatch.setattr(claude_code_git, "MAX_DIFF_BYTES", 4000)
    root = flagged()
    big = root / "conf" / "a.txt"
    big.write_bytes(b"line\n" * 2000)
    git(root, "add", "conf/a.txt")
    git(root, "commit", "-qm", "big")
    git(root, "update-index", AU, "conf/a.txt")
    big.write_bytes(f"line{end}".encode() * 2000)
    git(root, "checkout", "-q", "b.txt")
    assert commit_secrets("git commit -m x b.txt", str(root)) == []
    big.write_bytes(b"line\n" * 2000 + b"more\n")
    [reason] = commit_secrets("git commit -m x b.txt", str(root))
    assert "over 4000 bytes" in reason


def test_skip_worktree_files_are_not_read_for_a_path(flagged):
    """git commit <path> leaves such a file alone."""
    assert commit_secrets("git commit -m x .", str(flagged(SW))) == []


CLEAR = "git update-index --no-skip-worktree conf/a.txt && git commit -am x"


@pytest.mark.parametrize("bit", [AU, SW])
def test_clean_missing_and_committed_content_is_allowed(flagged, bit):
    root = flagged(bit, text="x\nlocal = 1\n")
    for command in (CLEAR, "git commit -m x ."):
        assert commit_secrets(command, str(root)) == []
    (root / "conf" / "a.txt").unlink()  # as in a sparse checkout
    for command in (CLEAR, "git commit -m x ."):
        assert commit_secrets(command, str(root)) == []


def test_only_lines_that_differ_from_the_index_count(flagged):
    root = flagged()
    git(root, "commit", "-qam", "the token is in HEAD")
    git(root, "update-index", AU, "conf/a.txt")
    (root / "conf" / "a.txt").write_text(f"x\nkey = {TOKEN}\nmore\n", "utf-8")
    assert commit_secrets("git commit -m x conf/a.txt", str(root)) == []
    (root / "conf" / "a.txt").write_text(f"x\nkey2 = {TOKEN}\n", "utf-8")
    assert commit_secrets("git commit -m x conf/a.txt", str(root))


@pytest.mark.parametrize(
    ("args", "expected"),
    [
        ([KEY, "-a", "-m", "x"], (True, False, ["x"])),
        ([KEY, "--all", "-m", "x"], (True, False, ["x"])),
        (["-m", "x", KEY, "a.txt"], (True, True, ["x"])),
        ([KEY, "-m", "x"], (False, False, ["x"])),
        (["-Sm", "-a", "-m", "x"], (True, False, ["x"])),
        ([f"-a{KEY[1:]}", "-m", "x"], (True, False, ["x"])),
        (["-a", KEY, "-mx"], (True, False, ["x"])),
        (["-S", "-am", "x"], (True, False, ["x"])),
        (["-uno", "-m", "x"], (False, False, ["x"])),
        (["-uno", "-a", "-m", "x"], (True, False, ["x"])),
        (["-quno", "-am", "x"], (True, False, ["x"])),
        (["--pathspec-f", "list"], (True, True, [])),
    ],
)
def test_attached_values_of_short_options(args, expected):
    assert _commit_args(args) == expected


@pytest.mark.parametrize(
    "command",
    [
        f"git commit {KEY} -a -m x",
        f"git commit -m x {KEY} b.txt",
        f"git commit {KEY} -m '{TOKEN}' --allow-empty",
    ],
)
@pytest.mark.parametrize("tool", ["Bash", "PowerShell"])
def test_a_key_id_does_not_hide_the_next_option(tmp_path, command, tool):
    root = tmp_path / "signed"
    init_repo(root)
    stage(root, "b.txt", "x\n")
    git(root, "commit", "-qm", "b")
    assert commit_secrets(command.replace(TOKEN, "x"), str(root), tool) == []
    if TOKEN not in command:
        (root / "b.txt").write_text(f"key = {TOKEN}\n", "utf-8")
        assert commit_secrets("git commit -uno --allow-empty -m x", str(root), tool) == []
    assert commit_secrets(command, str(root), tool)


@pytest.mark.skipif(sys.platform == "win32", reason="bash on PATH may be WSL's")
def test_git_records_what_the_check_reads(flagged):
    """The bits behave in git as the check assumes."""
    for bit, command, recorded in (
        (AU, "git commit -qm x .", True),
        (SW, "git commit -qm x .", False),
        (SW, CLEAR, True),
        (AU, "git add . && git commit -qm x", False),
    ):
        root = flagged(bit)
        subprocess.run(["bash", "-c", command], cwd=root, check=False, capture_output=True)
        assert (TOKEN in git(root, "log", "-p")) is recorded, command
        shutil.rmtree(root)


@pytest.mark.parametrize(
    ("command", "denied"),
    [
        ("git commit -m x `echo b.txt`", True),
        ("git commit -m x -- `echo b.txt`", True),
        ("git commit -m `date` b.txt", True),
        ("git commit -m `date` -a", True),
        ("git commit `echo -a` -m x", True),
        ("git commit -m `date`", False),
        ('git commit -m "a `date` b"', False),
        ("git commit -m x; echo `date` b.txt", False),
    ],
)
def test_a_backtick_substitution_does_not_end_the_arguments(tmp_path, command, denied):
    root = tmp_path / "ticks"
    init_repo(root)
    stage(root, "b.txt", "x\n")
    git(root, "commit", "-qm", "b")
    assert commit_secrets(command, str(root)) == []
    (root / "b.txt").write_text(f"key = {TOKEN}\n", "utf-8")
    assert bool(commit_secrets(command, str(root))) is denied


def test_only_so_many_commits_of_a_line_are_read_past_a_backtick(tmp_path, monkeypatch):
    root = tmp_path / "many"
    init_repo(root)
    stage(root, "b.txt", "x\n")
    git(root, "commit", "-qm", "b")
    (root / "b.txt").write_text(f"key = {TOKEN}\n", "utf-8")
    assert commit_secrets("git commit -m x", str(root)) == []
    monkeypatch.setattr(claude_code_git, "_MAX_COMMITS", 0)
    assert commit_secrets("git commit -m x", str(root))  # not read: it may take everything
