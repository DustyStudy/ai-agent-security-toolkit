"""r36: the example Claude Code policy denies other agents' steering files."""

from __future__ import annotations

import pytest

from agentsec.integrations.claude_code import BLOCK, handle
from tests.test_claude_code_hook import guard_for, pre, state, workspace  # noqa: F401


@pytest.mark.parametrize(
    "relative",
    [
        "AGENTS.override.md",
        "sub/agents.override.md",
        ".github/copilot-instructions.md",
        ".github/instructions/py.instructions.md",
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        ".clinerules/rule.md",
        ".windsurf/rules/a.md",
        ".gitmodules",
    ],
)
def test_example_policy_denies_other_agents_steering_files(workspace, state, relative):  # noqa: F811
    guard = guard_for(workspace)
    path = str(workspace / relative)
    assert handle(pre("Write", file_path=path, content="x"), guard, state).exit_code == BLOCK
    edit = pre("Edit", file_path=path, old_string="a", new_string="b")
    assert handle(edit, guard, state).exit_code == BLOCK


@pytest.mark.parametrize(
    "relative", ["docs/cursorrules.md", "docs/AGENTS.override.md.txt", "src/github/x.py"]
)
def test_example_policy_allows_look_alike_names(workspace, state, relative):  # noqa: F811
    guard = guard_for(workspace)
    ok = pre("Write", file_path=str(workspace / relative), content="x")
    assert handle(ok, guard, state).exit_code == 0
