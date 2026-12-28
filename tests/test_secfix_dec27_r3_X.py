"""Dec 27 round 3, lane X: steering files in the example hook policy, hook-remote in scan-config,
Poetry and PEP 735 dependencies in the inventory, git identity variables before a commit."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from agentsec.configscan._base import _COPILOT_DIRS, _classify
from agentsec.sandbox import Policy
from agentsec.sandbox.validators import check_arg

ROOT = Path(__file__).resolve().parents[1]

# ------------------------------------------------------------- X1: the example policy

STEERING = [
    *(f".github/{folder}/x.md" for folder in sorted(_COPILOT_DIRS)),
    ".github/hooks/start.json",
    ".github/mcp.json",
    ".github/lsp.json",
    ".github/copilot-instructions.md",
    ".github/instructions/a.instructions.md",
    ".agents/skills/x/SKILL.md",
    "pkg/.agents/skills/x/run.sh",
    ".devcontainer/devcontainer.json",
    ".devcontainer/py/devcontainer.json",
    ".devcontainer.json",
    ".claude.json",
    ".mcp.json",
]
ORDINARY = [
    ".github/ISSUE_TEMPLATE/bug.yml",
    ".github/dependabot.yml",
    ".github/actionlint.yaml",
    ".github/CODEOWNERS",
    ".github/PULL_REQUEST_TEMPLATE.md",
    "src/agents/helper.py",
    "docs/agents.txt",
    "docs/devcontainer.json",
    "src/pkg/skills/a.py",
    "src/hooks/start.json",
    "config/mcp.json",
]


@pytest.fixture(scope="module")
def tools():
    text = (ROOT / "examples" / "claude-code.policy.yaml").read_text("utf-8")
    text = text.replace("/home/me/project", ROOT.as_posix())
    return Policy.from_dict(yaml.safe_load(text)).tools


def refused(tools, tool: str, value: str) -> list[str]:
    arg = "command" if tool in ("Bash", "PowerShell") else "file_path"
    return check_arg(value, tools[tool].args[arg])


@pytest.mark.parametrize("path", STEERING)
def test_steering_files_scan_config_pins_are_refused(tools, path):
    assert _classify(tuple(path.split("/")))
    for tool in ("Edit", "Write"):
        assert refused(tools, tool, f"{ROOT.as_posix()}/{path}")
    for command in (
        f"echo x > {path}",
        f"echo x | tee -a ./{path}",
        f"sed -i s/a/b/ {path}",
        f"cp /tmp/x {path}",
        f"touch {path}",
    ):
        assert refused(tools, "Bash", command), command


@pytest.mark.parametrize(
    "command",
    [
        "cp /tmp/start.json .github/hooks",
        "cp /tmp/start.json .github/hooks/",
        "cp /tmp/x.yml .github/workflows",
        "cp -r /tmp/a .agents",
        "mv /tmp/d .devcontainer",
        "cp -t .agents/skills /tmp/a",
    ],
)
def test_a_copy_into_a_steering_folder_is_refused(tools, command):
    assert refused(tools, "Bash", command)


@pytest.mark.parametrize("path", ORDINARY)
def test_ordinary_files_still_pass(tools, path):
    assert refused(tools, "Write", f"{ROOT.as_posix()}/{path}") == []
    assert refused(tools, "Bash", f"echo x > {path}") == []


@pytest.mark.parametrize(
    "command",
    [
        "cat .github/hooks/start.json",
        "cp .github/workflows/ci.yml /tmp/x",
        "git add .agents/skills/x/SKILL.md .devcontainer.json",
        "git rm --cached .devcontainer/devcontainer.json",
        "ls .agents > out.txt",
        "devcontainer up --workspace-folder .",
    ],
)
def test_reading_and_staging_steering_files_still_pass(tools, command):
    assert refused(tools, "Bash", command) == []
