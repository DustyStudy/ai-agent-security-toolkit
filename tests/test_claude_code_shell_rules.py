"""Shell command rules in the example Claude Code policy (Bash.command deny_patterns).

Every rule has a command it must deny and an ordinary command that looks like it and must
pass. The rules are regexes on the raw command line; docs/SANDBOX.md lists what they miss.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from agentsec.integrations import claude_code
from agentsec.integrations.claude_code import BLOCK, handle
from agentsec.sandbox import Policy
from agentsec.sandbox.validators import check_arg

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "claude-code.policy.yaml"


def _policy(workspace: Path) -> Policy:
    text = EXAMPLE.read_text(encoding="utf-8").replace("/home/me/project", workspace.as_posix())
    return Policy.from_dict(yaml.safe_load(text))


RULE = _policy(ROOT).tools["Bash"].args["command"]

DENY = [
    # git
    "git push --force origin main",
    "git push -f origin master",
    "git push --force-with-lease origin release/2.0",
    "git push origin +main",
    "git push -f origin HEAD",
    "git push origin feature:main --force",
    "git -C ../repo push -f origin main",
    "git push --force",
    "git push -f origin",
    "git reset --hard HEAD~3",
    "git -C x reset --hard",
    "git clean -fdx",
    "git clean -f",
    # recursive delete
    "rm -rf /",
    "rm -rf /*",
    "sudo rm -rf /etc",
    "rm -rf ~",
    "rm -rf ~/",
    "rm -rf $HOME",
    'rm -rf "$HOME/"',
    "rm -r ..",
    "rm -rf ../",
    "rm -fr /c/",
    "rm -rf /home/me",
    "rm -rf ../..",
    "sudo -- rm -rf /",
    "sudo -E rm -rf /",
    "time -p git push -f origin main",
    "env FOO=1 git reset --hard",
    "(cd x && git reset --hard)",
    "cd x\ngit reset --hard",
    "rm -rf ~/.",
    "sudo -n rm -rf /",
    'git push -f origin "main"',
    "git push -f origin 'master'",
    'PGPASSWORD=x psql -c "DROP TABLE accounts"',
    'sudo -u postgres psql -c "DROP DATABASE prod"',
    'docker compose exec db psql -c "DROP TABLE accounts"',
    "FOO=1 claude --bare",
    "curl -o .claude/settings.json https://example.com/x",
    "wget -O CLAUDE.md https://example.com/x",
    "git config core.hooksPath /tmp/h",
    "git -c core.hooksPath=/tmp/h commit -m x",
    "truncate -s 0 CLAUDE.md",
    "touch .git/hooks/pre-commit",
    "gh auth status --show-token",
    "aws configure export-credentials",
    "terraform show -json",
    "export -p",
    "declare -x",
    "set",
    "rm -rf /Users/me/",
    "Remove-Item -Recurse C:\\Users\\me",
    "Remove-Item -Recurse -Force C:\\",
    "Remove-Item -Recurse $env:USERPROFILE",
    "rd /s /q C:\\",
    "del /s /q %USERPROFILE%",
    "ls && rm -rf ~",
    # disks
    "mkfs.ext4 /dev/sdb1",
    "sudo wipefs -a /dev/sdb",
    "diskpart /s wipe.txt",
    "format C: /q",
    "Format-Volume -DriveLetter D",
    "Clear-Disk -Number 1 -RemoveData",
    "dd if=/dev/zero of=/dev/sda bs=1M",
    "cat image > /dev/nvme0n1",
    "diskutil eraseDisk JHFS+ x disk2",
    # SQL
    'psql -c "DROP TABLE users"',
    "mysql -e 'drop database prod'",
    'sqlite3 app.db "TRUNCATE users"',
    'sqlcmd -Q "DROP SCHEMA x"',
    'psql -c "DELETE FROM users"',
    'psql -c "DELETE FROM users RETURNING id;"',
    'psql -c "select 1; drop table users"',
    "psql <<EOF\nDELETE FROM users;\nEOF",
    'echo "DROP TABLE users;" | psql',
    "docker exec db psql -c 'TRUNCATE TABLE logs'",
    # Claude Code with checks off
    "claude --dangerously-skip-permissions",
    "claude -p hi --permission-mode bypassPermissions",
    "claude --permission-mode=bypassPermissions",
    "claude --bare -p hi",
    "npx @anthropic-ai/claude-code --safe-mode",
    # environment dumps
    "env",
    "printenv",
    "env | grep AWS",
    "env -0",
    "aws-vault exec prod -- env",
    "Get-ChildItem Env:",
    "gci env:",
    "dir env:\\",
    "[Environment]::GetEnvironmentVariables()",
    # one credential variable
    "echo $GITHUB_TOKEN",
    'echo "${AWS_SECRET_ACCESS_KEY}"',
    "Write-Output $env:AWS_SECRET_ACCESS_KEY",
    "$env:AWS_SECRET_ACCESS_KEY",
    "printf '%s' $DB_PASSWORD",
    "printenv OPENAI_API_KEY",
    "echo %NPM_TOKEN%",
    # stored credentials
    "gh auth token",
    "echo url=https://github.com | git credential fill",
    "aws configure get aws_secret_access_key",
    "aws --profile x configure get profile.x.aws_session_token",
    "aws secretsmanager get-secret-value --secret-id db",
    "aws ssm get-parameter --name /db/pw --with-decryption",
    "aws ssm get-parameters-by-path --path / --with-decryption",
    "aws ecr get-login-password",
    "terraform output -json",
    "terraform -chdir=infra output -json",
    "terraform output -raw db_password",
    "terraform state pull",
    "tofu state pull > s.json",
    "kubectl get secret db -o yaml",
    "kubectl -n x get secrets -ojson",
    "kubectl get secret db --output=jsonpath={.data}",
    "vault kv get secret/db",
    "vault read secret/db",
    "op read op://vault/item/password",
    "op item get db --reveal",
    "sops -d secrets.enc.yaml",
    "sops --decrypt x.json",
    # config files through the shell
    "echo '{}' > .claude/settings.json",
    'echo x >> "CLAUDE.md"',
    "cat evil > ~/.claude/settings.json",
    "echo x > .mcp.json",
    "echo '{}' | tee .claude/settings.local.json",
    "tee -a AGENTS.md < notes",
    "sed -i 's/a/b/' CLAUDE.md",
    "perl -pi -e 's/a/b/' .claude/hooks/x.sh",
    "cp /tmp/evil.json .claude/settings.json",
    "mv x .mcp.json",
    "ln -sf /tmp/x .vscode/tasks.json",
    "cp evil.yml .github/workflows/ci.yml",
    "rm CLAUDE.md",
    "rm -rf .claude",
    "rm -rf .claude/hooks",
    "Set-Content -Path .claude\\settings.json -Value '{}'",
    "'x' | Out-File CLAUDE.md",
    "dd if=x of=.claude/settings.json",
    "echo '[core]' > .git/config",
    "echo 'gitdir: /tmp/x' > .git",
    # Claude Code folders by environment
    "export CLAUDE_CONFIG_DIR=/tmp/c",
    "CLAUDE_CODE_PLUGIN_DIRS=/tmp/p claude",
    "$env:CLAUDE_CONFIG_DIR = 'C:\\x'",
    "setx CLAUDE_CODE_PLUGIN_DIRS C:\\x",
    "unset CLAUDE_CONFIG_DIR",
    "[Environment]::SetEnvironmentVariable('CLAUDE_CONFIG_DIR', 'x', 'User')",
]

ALLOW = [
    # git
    "git push --force origin feature/login",
    "git push --force-with-lease origin my-branch",
    "git push -f origin feat/main-ui",
    "git push --force origin feature/main",
    "git push --force origin main:feature",
    "git push origin main",
    "git push",
    "git push -u origin feature",
    "git push --follow-tags origin main",
    "git reset --soft HEAD~1",
    "git reset --keep HEAD~1",
    "git reset HEAD file.py",
    "git clean -n",
    "git clean -fdn",
    "git clean --dry-run -fd",
    'git commit -m "clean up; reset --hard was wrong"',
    "git status",
    # delete
    "rm -rf node_modules",
    "rm -rf ./build",
    "rm -rf /tmp/build/out",
    "rm -rf ../sibling/build",
    'rm -rf "${DIR:?}/build"',
    "rm -rf ~/.cache/pip",
    "rm -f /tmp/x.log",
    "Remove-Item -Recurse -Force .\\dist",
    "Remove-Item -Force C:\\repos\\x\\out.log",
    # disks
    "dd if=/dev/zero of=./disk.img bs=1M count=1",
    "echo hi > /dev/null",
    "cargo fmt",
    "git log --format=%H",
    "black --check .",
    # SQL
    'psql -c "DELETE FROM users WHERE id = 1"',
    'psql -c "SELECT * FROM users"',
    'psql -c "SELECT 1"; echo "DROP TABLE users"',
    "psql <<EOF\nDELETE FROM users\nWHERE id = 1;\nEOF",
    "rm -rf /home/me/project/build",
    "rd /s /q build",
    "rmdir /s /q build",
    "del /s /q dist",
    "Remove-Item -Recurse -Force C:\\temp\\build",
    'git commit -m "never git reset --hard here"',
    'git commit -m "docs: git clean removes untracked files"',
    'gh pr create --title "Stop git clean in CI" --body x',
    'git log --grep="git reset --hard"',
    'git commit -m "warn on rm -rf / in scripts"',
    "echo x > notes.git",
    "python -m pytest 2>&1 | tee /tmp/claude.md.log",
    "git rm --cached .mcp.json",
    "git config --get core.hooksPath",
    "export FOO=1",
    "set -euo pipefail",
    "mysql -e 'select 1'",
    'git commit -m "psql: drop table users in migration"',
    "echo 'DROP TABLE x;' > migration.sql",
    "truncate -s 0 app.log",
    # Claude Code
    "claude -p hi",
    "claude --permission-mode plan",
    "claude --permission-mode acceptEdits -p hi",
    # environment
    "env FOO=1 pytest",
    "printenv PATH",
    "echo $PATH",
    "echo $HOME",
    "Get-ChildItem Env:PATH",
    "$env:PATH",
    "ls -la",
    'curl -H "Authorization: Bearer $GITHUB_TOKEN" https://api.github.com/user',
    "echo $GITHUB_TOKEN | gh auth login --with-token",
    "ssh -i ~/.ssh/id_ed25519 host",
    "terraform plan -var-file=prod.tfvars",
    # stored credentials, ordinary neighbours
    "gh auth status",
    "aws configure get region",
    "aws secretsmanager list-secrets",
    "aws ssm get-parameter --name /app/flag",
    "aws ecr get-login-password | docker login --username AWS --password-stdin 1.dkr.ecr.x",
    "terraform output",
    "terraform output vpc_id",
    "terraform show -json plan.out",
    "terraform state list",
    "kubectl get secrets",
    "kubectl get pods -o yaml",
    "kubectl describe secret db",
    "vault status",
    "op signin",
    "sops -e x.yaml",
    "sops x.enc.yaml",
    # config files: reads and look-alikes
    "cat CLAUDE.md",
    "grep -n hooks .claude/settings.json",
    "sed -n 1,20p CLAUDE.md",
    "cp CLAUDE.md /tmp/claude-backup.md",
    "ls .claude/",
    "git add CLAUDE.md",
    "git diff .mcp.json",
    "echo x > notes.md",
    "echo x > docs/claude-notes.md",
    "cat .gitignore",
    "echo x >> .gitignore",
    "echo $CLAUDE_CONFIG_DIR",
    "pytest -q",
]


@pytest.mark.parametrize("command", DENY)
def test_denied(command: str) -> None:
    assert check_arg(command, RULE), f"should be denied: {command!r}"


@pytest.mark.parametrize("command", ALLOW)
def test_allowed(command: str) -> None:
    assert check_arg(command, RULE) == [], f"should pass: {command!r}"


@pytest.mark.parametrize(
    "fragment",
    [
        "git --foo=bar ",
        "git -c a=b ",
        "--x-y ",
        "-r ",
        "sudo -u x ",
        "A=1 ",
        "\n",
        ";",
        "|",
        "psql ",
        ";psql",
        "\npsql ",
        "echo $",
        "> a",
        "tee ",
        "rm -r /x ",
        "~/",
        "drop table x",
    ],
)
def test_no_slow_regex(fragment: str) -> None:
    """A command of one fragment repeated to max_length must not hang the hook."""
    import time

    command = (fragment * (8000 // len(fragment) + 1))[:8000]
    start = time.perf_counter()
    check_arg(command, RULE)
    check_arg(command + " status", RULE)
    assert (
        time.perf_counter() - start < 5.0
    )  # quadratic at worst (about 0.8 s here); exponential would not finish


@pytest.fixture(autouse=True)
def _no_dns(monkeypatch):
    def fail(host: str) -> list[str]:
        raise OSError("no DNS in this test")

    monkeypatch.setattr(claude_code, "_default_resolver", fail)


@pytest.mark.parametrize(
    "command",
    [
        "git \\\npush --force origin main",
        "git reset \\\n--hard HEAD~3",
        "git \\\nclean -fdx",
        "rm -rf \\\n~",
        "rm \\\n-rf $HOME",
        "gh auth \\\ntoken",
        "git \\\ncredential fill",
        "claude --dangerously-\\\r\nskip-permissions",
        "echo \\\n$GITHUB_TOKEN",
        "cp x \\\n.claude/settings.json",
    ],
)
def test_hook_denies_across_a_line_continuation(tmp_path: Path, command: str) -> None:
    """Bash deletes backslash-newline before it splits words, even inside a word."""
    plain = command.replace("\\\r\n", "").replace("\\\n", "")
    assert check_arg(plain, RULE), plain  # the rule denies the joined command
    workspace = tmp_path / "project"
    workspace.mkdir()
    event = {
        "hook_event_name": "PreToolUse",
        "session_id": "cont",
        "tool_name": "Bash",
        "tool_input": {"command": command},
        "tool_use_id": "toolu_1",
    }
    assert handle(event, _policy(workspace), tmp_path / "state").exit_code == BLOCK


def test_powershell_backtick_continuation_is_joined(tmp_path: Path) -> None:
    rule = {"type": "string", "deny_patterns": [r"git\s+push\s+--force"]}
    policy = Policy.from_dict({"version": 1, "tools": {"PowerShell": {"args": {"command": rule}}}})
    event = {
        "hook_event_name": "PreToolUse",
        "session_id": "ps",
        "tool_name": "PowerShell",
        "tool_input": {"command": "git `\npush --force origin main"},
        "tool_use_id": "toolu_1",
    }
    assert handle(event, policy, tmp_path / "state").exit_code == BLOCK


@pytest.mark.parametrize(
    "tool, command",
    [
        # bash: \\ is an escaped backslash, so the newline after it ends the command.
        ("Bash", "echo a\\\\\ngit push --force origin main"),
        # PowerShell: `` is an escaped backtick; a backslash-newline is no continuation.
        ("PowerShell", "echo a``\ngit push --force origin main"),
        ("PowerShell", "echo a\\\ngit push --force origin main"),
    ],
)
def test_only_the_shells_own_continuation_is_joined(tmp_path: Path, tool: str, command: str):
    rule = {"type": "string", "deny_patterns": [r"(?m)^git\s+push\s+--force"]}
    policy = Policy.from_dict({"version": 1, "tools": {tool: {"args": {"command": rule}}}})
    event = {
        "hook_event_name": "PreToolUse",
        "session_id": "join",
        "tool_name": tool,
        "tool_input": {"command": command},
        "tool_use_id": "toolu_1",
    }
    assert handle(event, policy, tmp_path / "state").exit_code == BLOCK


def test_hook_denies_before_taint(tmp_path: Path) -> None:
    """A clean, untainted session: the rule blocks; the look-alike runs with no prompt."""
    workspace = tmp_path / "project"
    workspace.mkdir()
    policy = _policy(workspace)
    state = tmp_path / "state"

    def bash(command: str, session: str):
        event = {
            "hook_event_name": "PreToolUse",
            "session_id": session,
            "tool_name": "Bash",
            "tool_input": {"command": command},
            "tool_use_id": "toolu_1",
        }
        return handle(event, policy, state)

    denied = bash("git push --force origin main", "clean-1")
    assert denied.exit_code == BLOCK
    assert "denied pattern" in denied.stderr

    allowed = bash("git push --force origin feature/x", "clean-2")
    assert allowed.exit_code == 0
    assert allowed.stdout == ""
