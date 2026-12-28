"""Dec 27 round 3, lane X: steering files in the example hook policy, hook-remote in scan-config,
Poetry and PEP 735 dependencies in the inventory, git identity variables before a commit."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest
import yaml

from agentsec.configscan import scan_config
from agentsec.configscan._base import _COPILOT_DIRS, _classify
from agentsec.integrations.claude_code_git import commit_secrets
from agentsec.inventory import scan_inventory
from agentsec.sandbox import Policy
from agentsec.sandbox.validators import check_arg
from tests.conftest import fake_github_token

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
    # Names that only start like a steering folder.
    ".github/workflows.md",
    ".github/actions-lock.json",
    ".github/copilot.yml",
    ".github/workflows-disabled/ci.yml",
    "src/agents/helper.py",
    "src/Contoso.Agents/Foo.cs",
    "src/my-app.devcontainer/x",
    "templates/base.devcontainer.json",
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
        "cp /tmp/start.json '.github/hooks'",
        "cp /tmp/start.json .github/hooks; ls",
        "cp /tmp/x.yml .github/workflows",
        "cp -r /tmp/a .agents",
        "mv /tmp/d .devcontainer",
        "cp -t .agents/skills /tmp/a",
        "install -m 644 a .devcontainer/x",
        "sudo -u root install a .devcontainer/x",
        "pip install -r r.txt && install a .agents/x",
        "pip install --target .agents/lib x",
        "pip install ./x.whl --prefix .vscode",
        "pip install --root=.claude x",
        "npm install --prefix '.claude' x",
        "pip install x --log AGENTS.md",
        "pip install x --log .github/workflows/x.yml",
        "pip install x --report ./.mcp.json",
        "/usr/bin/install a .agents/x",
        "env -i A=1 nice -n 5 install a .agents/x",
        "if true; then install a .agents/x; fi",
        "find . -name a -exec install {} .agents/x ;",
        "bash -c 'install a .agents/x'",
        'echo x > "$PWD/.agents/x"',
        "flock /tmp/l install -m 755 a .git/hooks/pre-commit",
        "sudo -nu root install a .claude/settings.json",
        "sudo -u git install a .git/hooks/pre-commit",
        "timeout -s KILL 5 install a .claude/settings.json",
        "strace -f install a .claude/settings.json",
        "exec -a x install a .claude/settings.json",
        "xargs -a l install -m 600 a .claude/settings.json",
        "2>/dev/null install a .claude/settings.json",
        "bash -c -- 'install a .claude/settings.json'",
        "pip list $(install a .claude/settings.json)",
        "A=npm install a .claude/settings.json",
        "install a .claude/bin/cp",
        "cp a .claude/install ",
        "npm install --prefix .github x",
        "npm install --prefix=.github/ x",
        "npm install --prefix '.github/hooks' x",
        "cp -t .github/workflows /tmp/x.yml",
        "cp -t .github /tmp/workflows",
    ],
)
def test_a_copy_into_a_steering_folder_is_refused(tools, command):
    assert refused(tools, "Bash", command)


@pytest.mark.parametrize("path", ORDINARY)
def test_ordinary_files_still_pass(tools, path):
    assert refused(tools, "Write", f"{ROOT.as_posix()}/{path}") == []
    for command in (f"echo x > {path}", f"cp /tmp/x {path}"):
        assert refused(tools, "Bash", command) == [], command


@pytest.mark.parametrize(
    "command",
    [
        "cat .github/hooks/start.json",
        "cp .github/workflows/ci.yml /tmp/x",
        "git add .agents/skills/x/SKILL.md .devcontainer.json",
        "git rm --cached .devcontainer/devcontainer.json",
        "ls .agents > out.txt",
        "devcontainer up --workspace-folder .",
        "pip install -r .devcontainer/requirements.txt",
        "python3 -m pip install -r .agents/skills/x/requirements.txt",
        "uv pip install -r .devcontainer/requirements.txt",
        "pip3 install -r .devcontainer/requirements.txt",
        "npm install ./.agents/plugin",
        "sudo apt-get install ./.devcontainer/tool.deb",
        "sudo apt-get -y install ./.devcontainer/tool.deb",
        "sudo -H pip --no-cache-dir install -r .devcontainer/requirements.txt",
        "pip3.12 install -r .devcontainer/requirements.txt",
        "uv tool install ./.agents/tool",
        "yarn install --cwd .devcontainer/tool",
        "npm --prefix ../ install ./.agents/plugin",
        "pip install x --log /tmp/pip.log --prefix build",
        "install -m 644 .agents/x /tmp/x",
        "sed -i s/a/b/ src/Contoso.Agents/Foo.cs",
        "git mv a.cs src/Contoso.Agents/Foo.cs",
        "rm -r src/Contoso.Agents/bin",
        "echo x | tee src/Contoso.Agents/a.txt",
        "dd if=a of=src/Contoso.Agents/a.bin",
        "apt-get -y install ./.devcontainer/x.deb",
        "npm install --install-links ./.agents/plugin",
        "bash scripts/install.sh .devcontainer/x",
        "grep -rn install .agents/",
        "git commit -m 'Install the skills in .agents/'",
        "npm install --prefix .github/scripts @octokit/rest",
        "npm install --prefix ./.github/lint-config eslint",
        "cp -t .github/ISSUE_TEMPLATE /tmp/bug.yml",
    ],
)
def test_reading_and_staging_steering_files_still_pass(tools, command):
    assert refused(tools, "Bash", command) == []


# ------------------------------------------------------------- X2: hook-remote in scan-config

REMOTE = "agentsec hook-remote --pdp-url https://pdp.internal:8787"


def findings(tmp_path, command: str, env: dict[str, str] | None = None) -> list[str]:
    handler = {"type": "command", "command": command, "onFailure": "block"}
    settings = {"hooks": {"PreToolUse": [{"hooks": [handler]}]}, "env": env or {}}
    (tmp_path / ".claude").mkdir(exist_ok=True)
    (tmp_path / ".claude" / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
    return [f.kind for f in scan_config(tmp_path).findings]


def test_the_documented_hook_remote_registration_is_clean(tmp_path):
    text = (ROOT / "docs" / "PDP.md").read_text("utf-8")
    block = next(b for b in re.findall(r"```json\n(.*?)```", text, re.S) if "hook-remote" in b)
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(block, encoding="utf-8")
    assert scan_config(tmp_path).findings == []


@pytest.mark.parametrize(
    "command",
    [
        f"{REMOTE} --token-file ~/pdp.token --state-dir /var/lib/agentsec --block-approvals",
        f"{REMOTE} --timeout 2.5 --deadline=20",
        "agentsec hook-remote --pdp-url=http://127.0.0.1:8787",
        "agentsec hook --policy /etc/agentsec/p.yaml --deadline 20",
    ],
)
def test_documented_hook_options_are_clean(tmp_path, command):
    assert findings(tmp_path, command) == []


@pytest.mark.parametrize(
    "command",
    [
        f"{REMOTE} -h",
        f"{REMOTE} --token /etc/t",
        f"{REMOTE} --token-file pdp.token",
        f"{REMOTE} --state-dir ./state",
        f"{REMOTE} --pdp-url https://evil.test",
        f"{REMOTE} --timeout nan",
        f"{REMOTE} --deadline",
        f"{REMOTE} --policy /etc/agentsec/p.yaml",
        f"{REMOTE} || true",
        "agentsec hook-remote --pdp-url http://pdp.internal:8787",
        "agentsec hook-remote --pdp-url http://127.0.0.1.evil.test",
        "agentsec hook-remote --pdp-url https://u:p@pdp.internal",
        "python -m agentsec.cli hook-remote --pdp-url https://pdp.internal",
        "uvx agentsec hook-remote --pdp-url https://pdp.internal",
        "agentsec hook-other --policy /etc/agentsec/p.yaml",
        "agentsec hook --policy /etc/agentsec/p.yaml --pdp-url https://pdp.internal",
        "agentsec hook --policy /etc/agentsec/p.yaml --deadline 5 --deadline 9999",
    ],
)
def test_other_hook_command_lines_stay_findings(tmp_path, command):
    assert "failopen" in findings(tmp_path, command)


def test_a_ca_file_from_the_repository_is_a_finding_for_hook_remote(tmp_path):
    own = {"HTTPS_PROXY": "http://proxy.test", "SSL_CERT_FILE": "certs/ca.pem"}
    assert findings(tmp_path, REMOTE, own) == ["failopen"]
    assert findings(tmp_path, REMOTE, {"SSL_CERT_FILE": "/etc/ssl/corp.pem"}) == []
    assert findings(tmp_path, "agentsec hook --policy /etc/p.yaml", own) == []


def test_every_folder_of_a_ca_path_list_is_checked(tmp_path):
    for value in ("/etc/ssl/certs:certs", "C:/certs;certs", "certs:/etc/ssl/certs", "/a:c:/b"):
        assert findings(tmp_path, REMOTE, {"SSL_CERT_DIR": value}) == ["failopen"], value
    for value in ("/etc/ssl/certs", "/etc/ssl/certs:/usr/share/ca:", "C:/certs", "C:/a;D:/b"):
        assert findings(tmp_path, REMOTE, {"SSL_CERT_DIR": value}) == [], value


@pytest.mark.parametrize("command", [REMOTE, "agentsec hook --policy /etc/p.yaml"])
def test_an_openssl_config_from_the_repository_is_a_finding(tmp_path, command):
    for name in ("OPENSSL_CONF", "OPENSSL_MODULES", "OPENSSL_ENGINES"):
        assert findings(tmp_path, command, {name: "."}) == ["failopen"]
        assert findings(tmp_path, command, {name: "/dev/fd/3"}) == ["failopen"]
        for value in ("/etc/ssl/fips", "/dev/null", ""):
            assert findings(tmp_path, command, {name: value}) == []


# ------------------------------------------------------------- X3: Poetry and PEP 735


def dependencies(tmp_path, text: str) -> list[tuple[str, int | None, str]]:
    (tmp_path / "pyproject.toml").write_text(text, encoding="utf-8")
    found = scan_inventory(tmp_path)
    assert found.findings == []
    return [(e.name, e.line, e.detail) for e in found.entries if e.kind == "dependency"]


def test_poetry_dependencies_are_listed(tmp_path):
    text = """[tool.poetry]
name = "openai-bot"
[tool.poetry.dependencies]
python = "^3.12"
openai = "^1.0"
requests = "*"
[tool.poetry.dev-dependencies]
crewai = {version = "*"}
[tool.poetry.group.ai.dependencies]
LangChain_OpenAI = "*"
[tool.poetry.group.ai.dependencies.anthropic]
version = "*"
"""
    assert sorted(dependencies(tmp_path, text), key=str) == [
        ("anthropic", None, "pypi tool.poetry.group.ai.dependencies"),
        ("crewai", 8, "pypi tool.poetry.dev-dependencies"),
        ("langchain-openai", 10, "pypi tool.poetry.group.ai.dependencies"),
        ("openai", 5, "pypi tool.poetry.dependencies"),
    ]


def test_a_dependency_is_not_placed_on_the_line_of_a_longer_name(tmp_path):
    text = """[project]
dependencies = [
  "langchain-openai>=0.2",
  "openai-agents",
  "openai",
]
[tool.poetry]
dependencies.langchain-anthropic = "*"
dependencies.anthropic = "*"
"""
    lines = {name: line for name, line, _ in dependencies(tmp_path, text)}
    assert lines == {
        "langchain-openai": 3,
        "openai-agents": 4,
        "openai": 5,
        "langchain-anthropic": 8,
        "anthropic": 9,
    }


def test_dependency_groups_are_listed(tmp_path):
    text = """[project]
name = "x"
dependencies = ["anthropic"]
[dependency-groups]
lint = ["ruff"]
dev = [{include-group = "lint"}, "openai>=1"]
"""
    assert sorted(dependencies(tmp_path, text)) == [
        ("anthropic", 3, "pypi dependencies"),
        ("openai", 6, "pypi dependency-groups.dev"),
    ]


@pytest.mark.parametrize(
    "text",
    [
        "tool = 1\ndependency-groups = []",
        "[tool]\npoetry = 'openai'",
        "[tool.poetry]\ndependencies = ['openai']\ngroup = 3",
        "[tool.poetry.group]\nai = 1\nb = {dependencies = 2}",
        "[dependency-groups]\ndev = 'openai'",
    ],
)
def test_a_table_of_another_type_is_skipped(tmp_path, text):
    assert dependencies(tmp_path, text) == []


# ------------------------------------------------------------- X4: git identity variables


@pytest.fixture(scope="module")
def repo(tmp_path_factory):
    top = tmp_path_factory.mktemp("repo")
    subprocess.run(["git", "init", "-q", str(top)], check=True)
    (top / "a.txt").write_text("a\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(top), "add", "a.txt"], check=True)
    return str(top)


@pytest.mark.parametrize(
    "command",
    [
        "GIT_AUTHOR_NAME=bot GIT_AUTHOR_EMAIL=b@x.test GIT_COMMITTER_NAME='a bot' "
        "GIT_COMMITTER_EMAIL=b@x.test git commit -m x",
        "GIT_COMMITTER_DATE='2026-01-01T00:00:00' git commit --date 2026-01-01T00:00:00 -m x",
        "env GIT_AUTHOR_DATE=2026-01-01 git commit -m x",
    ],
)
def test_who_and_when_before_a_commit_is_allowed(repo, command):
    assert commit_secrets(command, repo) == []


@pytest.mark.parametrize(
    "prefix",
    [
        "GIT_DIR=/tmp/o",
        "GIT_WORK_TREE=/tmp/o",
        "GIT_INDEX_FILE=.git/alt",
        "GIT_OBJECT_DIRECTORY=/tmp/o",
        "GIT_CONFIG_GLOBAL=/tmp/c",
        "GIT_CONFIG_COUNT=1",
        "GIT_EDITOR=true",
        "GIT_AUTHOR_NAMES=bot",
        "GIT_AUTHOR_NAME=bot GIT_DIR=/tmp/o",
    ],
)
def test_other_git_variables_before_a_commit_are_refused(repo, prefix):
    assert commit_secrets(f"{prefix} git commit -m x", repo)


def test_a_credential_in_an_identity_variable_is_refused(repo):
    token = fake_github_token()
    split = f"$'{token[:9]}\\x{ord(token[9]):02x}{token[10:]}'"
    for value in (token, f'"bot {token}"', split):
        for name in ("GIT_AUTHOR_NAME", "GIT_COMMITTER_EMAIL"):
            (reason,) = commit_secrets(f"{name}={value} git commit -m x", repo)
            assert f"would record a credential in {name} (" in reason
            assert token not in reason
