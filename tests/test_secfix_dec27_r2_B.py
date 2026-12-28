"""agentsec hook, Dec 27 lane B, round 2: many redirections, an apostrophe outside a string, git
from a substitution, names Windows shortens, and plain spellings the example rules missed."""

from __future__ import annotations

import os
import shutil
import time

import pytest

from agentsec.integrations.claude_code_git import _git_calls, commit_secrets
from tests.conftest import fake_github_token
from tests.test_claude_code_hook_events import (
    git,
    hermetic_git,  # noqa: F401 - autouse fixture
    init_repo,
)

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")

TOKEN = fake_github_token()


@pytest.fixture(scope="module")
def repos(tmp_path_factory):
    """(a clean repository, the same with a token in an untracked file and in a changed one)."""
    base = tmp_path_factory.mktemp("r2B")
    pair = []
    for name in ("clean", "leaky"):
        repo = base / name
        repo.mkdir()
        init_repo(repo)
        (repo / "f.txt").write_text("a\n")
        (repo / "sub").mkdir()
        git(repo, "add", "-A")
        git(repo, "commit", "-qm", "base")
        pair.append(repo)
    (pair[1] / "f.txt").write_text(TOKEN + "\n")
    (pair[1] / "k.txt").write_text(TOKEN + "\n")
    return pair


def reasons(command, repo, tool="Bash"):
    return " | ".join(commit_secrets(command, str(repo), tool))


# ------------------------------------------------- B2: redirections
@pytest.mark.parametrize(
    "command",
    [
        "git log & >f git commit -a",
        "git 2>/dev/null commit -a",
        ">log git 2>&1 commit -a",
        "echo x; >log git 2>&1 commit -a",
        "A=b >f git 2>/dev/null commit -a",
        "cat <<E >f\nx\nE\ngit commit -a",
        "echo x > f 2>&1 && git commit -a",
    ],
)
def test_commit_among_redirections_is_placed_once(command):
    placed = [c.args for c in _git_calls(command, "/r") if c.args[:1] == ["commit"]]
    assert placed == [["commit", "-a"]]


def test_folder_change_with_a_redirection_is_followed():
    [call] = _git_calls("cd x 2>/dev/null; git commit", "r")
    assert call.here == os.path.join("r", "x")


def test_many_redirections_take_linear_time(repos):
    page = "<li><a href='/x'><b>Guide</b></a></li>" * 1600
    start = time.perf_counter()
    assert not reasons(f"cat > i.html <<'EOF'\n{page}\nEOF\ngit commit -m x", repos[0])
    assert time.perf_counter() - start < 12  # was over 30 s
