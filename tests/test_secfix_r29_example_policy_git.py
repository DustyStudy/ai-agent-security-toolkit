"""Round 29: the example Claude Code policy denies every Write/Edit that makes git load a config
the agent wrote: the `.git` gitfile ("gitdir: <path>") in a worktree or submodule, a bare-repo
layout (HEAD) planted anywhere, and local GitHub actions that workflows run."""

from __future__ import annotations

import pytest

from agentsec.integrations.claude_code import BLOCK, handle
from tests.test_claude_code_hook import guard_for, pre, state, workspace

__all__ = ["state", "workspace"]  # fixtures, reused


@pytest.mark.parametrize(
    "relative",
    [
        ".git",
        "sub/.git",
        ".GIT",
        ".git::$DATA",
        ".git:stream",
        "fake/HEAD",
        "fake/head",
        ".github/actions/x/action.yml",
    ],
)
def test_writes_that_redirect_git_are_denied_even_in_a_clean_session(workspace, state, relative):
    guard = guard_for(workspace)
    path = str(workspace / relative)
    write = pre("Write", file_path=path, content="gitdir: fake\n")
    assert handle(write, guard, state).exit_code == BLOCK
    edit = pre("Edit", file_path=path, old_string="a", new_string="b")
    assert handle(edit, guard, state).exit_code == BLOCK


def test_an_existing_gitfile_is_denied_through_its_resolved_path(workspace, state):
    (workspace / "wt").mkdir()
    (workspace / "wt" / ".git").write_text("gitdir: /elsewhere\n", encoding="utf-8")
    guard = guard_for(workspace)
    for spelling in ("wt/.git", "wt/./.git", "wt/x/../.git"):
        write = pre("Write", file_path=str(workspace / spelling), content="gitdir: fake\n")
        assert handle(write, guard, state).exit_code == BLOCK, spelling


@pytest.mark.parametrize(
    "relative",
    [
        ".gitignore",
        ".gitattributes",
        "docs/.github.md",
        "my.git/readme.txt",
        "src/git.py",
        "HEADER.md",
        "docs/HEAD.md",
        "fake/config",
        ".github/ISSUE_TEMPLATE/bug.md",
    ],
)
def test_ordinary_files_with_similar_names_are_still_allowed(workspace, state, relative):
    write = pre("Write", file_path=str(workspace / relative), content="x")
    assert handle(write, guard_for(workspace), state).exit_code == 0
