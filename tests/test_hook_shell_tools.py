"""Every Claude Code tool that runs bash gets the checks the hook gives Bash."""

import subprocess

import pytest

from agentsec.integrations.claude_code import BLOCK, SHELL_TOOLS, handle, handle_remote
from agentsec.sandbox import Policy
from tests.conftest import fake_github_token

POSIX_TOOLS = ["Bash", "Monitor"]


def _shell_event(tool, command, cwd):
    event = {"hook_event_name": "PreToolUse", "session_id": "s", "tool_name": tool}
    return {**event, "cwd": str(cwd), "tool_input": {"command": command}}


def test_monitor_is_read_as_bash():
    assert {t for t, shell in SHELL_TOOLS.items() if shell == "Bash"} == set(POSIX_TOOLS)


@pytest.mark.parametrize("tool", POSIX_TOOLS)
def test_every_posix_shell_tool_gets_the_same_readings(tool, tmp_path):
    rule = {"type": "string", "deny_patterns": [r"git\s+push\s+.*-f\b"]}
    policy = Policy.from_dict({"tools": {tool: {"args": {"command": rule}}}})
    push = "git push -f origin main"
    denied = [push, "git pu''sh -f origin main", "git pu\\\nsh -f origin main"]
    denied += ['"git" push -f', "git 2>/dev/null push -f", "git\\\n push \\\n-f", "# x \\\n" + push]
    for command in denied:
        got = handle(_shell_event(tool, command, tmp_path), policy, tmp_path / "s")
        assert got.exit_code == BLOCK, command
    for command in ("echo ok", "git status", "tail -f app.log"):
        got = handle(_shell_event(tool, command, tmp_path), policy, tmp_path / "s")
        assert (got.exit_code, got.stdout) == (0, ""), command


@pytest.mark.parametrize("tool", POSIX_TOOLS)
def test_every_posix_shell_tool_has_its_commits_checked(tool, tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / "a.txt").write_text(f"key = {fake_github_token()}\n")
    subprocess.run(["git", "-C", str(repo), "add", "a.txt"], check=True)
    policy = Policy.from_dict({"tools": {tool: {"args": {"command": {"type": "string"}}}}})

    class Client:  # a PDP that allows everything: the hook checks the commit itself
        def check(self, kind, body):
            return {"action": "allow"}

    for command, code in (("git commit -m x", BLOCK), ("git status", 0)):
        event = _shell_event(tool, command, repo)
        assert handle(event, policy, tmp_path / "s").exit_code == code, command
        assert handle_remote(event, Client()).exit_code == code, command


def test_monitor_stays_denied_when_unlisted_and_may_have_no_command(tmp_path):
    event = _shell_event("Monitor", "echo ok", tmp_path)
    assert handle(event, Policy.from_dict({"tools": {}}), tmp_path / "s").exit_code == BLOCK
    policy = Policy.from_dict({"tools": {"Monitor": {"args": {"ws": {"type": "string"}}}}})
    event["tool_input"] = {"ws": "wss://a.example"}
    assert handle(event, policy, tmp_path / "s").exit_code == 0
