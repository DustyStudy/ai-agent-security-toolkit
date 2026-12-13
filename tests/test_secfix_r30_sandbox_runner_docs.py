"""Round-30 fixes: argv[0] link chains under network='inherit', the AF_VSOCK gap, Grep globs."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from agentsec.integrations import claude_code
from agentsec.integrations.claude_code import BLOCK, handle
from agentsec.sandbox import ExecRule, Policy, SafeCommandRunner
from agentsec.sandbox import subprocess_runner as runner_mod

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "claude-code.policy.yaml"
SANDBOX_MD = ROOT / "docs" / "SANDBOX.md"
PY = os.path.realpath(sys.executable)

posix_links = pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks")


def _symlink_or_skip(target, link) -> None:
    try:
        os.symlink(target, link)
    except OSError as e:  # Windows without the symlink privilege
        pytest.skip(f"cannot create symlinks here: {e}")


# [24] network='inherit' must refuse an argv[0] whose link chain passes through cwd_roots:
# CPython resolves argv[0] itself to find its stdlib and sitecustomize.


@posix_links
@pytest.mark.parametrize("network", ["inherit", "none"])
def test_link_chain_through_cwd_roots_is_refused_in_every_mode(tmp_path, monkeypatch, network):
    repo, outside = tmp_path / "repo", tmp_path / "outside"
    (repo / ".venv" / "bin").mkdir(parents=True)
    outside.mkdir()
    os.symlink(PY, repo / ".venv" / "bin" / "python")
    os.symlink(repo / ".venv" / "bin" / "python", outside / "py")
    if network == "none":
        monkeypatch.setattr(runner_mod, "_no_network_prefix", lambda: [PY])
        monkeypatch.setattr(runner_mod, "_ISOLATION_HELPERS", ())
    with pytest.raises(ValueError, match="starting it looks up a link in"):
        SafeCommandRunner(
            {"py": ExecRule(executable=str(outside / "py"))}, cwd_roots=[str(repo)], network=network
        )


@posix_links
def test_a_venv_link_inside_cwd_roots_is_refused_without_a_prefix(tmp_path):
    # An activated venv in the repository: .venv/bin/python is found first on PATH.
    repo = tmp_path / "repo"
    (repo / ".venv" / "bin").mkdir(parents=True)
    os.symlink(PY, repo / ".venv" / "bin" / "python")
    with pytest.raises(ValueError, match="starting it looks up a link in"):
        SafeCommandRunner(
            {"py": ExecRule(executable=str(repo / ".venv" / "bin" / "python"))},
            cwd_roots=[str(repo)],
        )


@posix_links
def test_relative_chain_through_a_directory_link_in_cwd_roots_is_refused(tmp_path):
    repo, outside = tmp_path / "repo", tmp_path / "outside"
    repo.mkdir()
    outside.mkdir()
    os.symlink(os.path.dirname(PY), repo / "bin")
    os.symlink(f"../repo/bin/{os.path.basename(PY)}", outside / "py")
    with pytest.raises(ValueError, match="starting it looks up a link in"):
        SafeCommandRunner({"py": ExecRule(executable=str(outside / "py"))}, cwd_roots=[str(repo)])


@posix_links
def test_link_to_a_directory_link_named_with_dotdot_through_cwd_roots_is_refused(tmp_path):
    # outside/py -> ../repo/sub/../bin/python: the ".." is resolved inside the repo.
    repo, outside = tmp_path / "repo", tmp_path / "outside"
    (repo / "sub").mkdir(parents=True)
    outside.mkdir()
    os.symlink(os.path.dirname(PY), repo / "bin")
    os.symlink(f"../repo/sub/../bin/{os.path.basename(PY)}", outside / "py")
    with pytest.raises(ValueError, match="starting it looks up a link in"):
        SafeCommandRunner({"py": ExecRule(executable=str(outside / "py"))}, cwd_roots=[str(repo)])


@posix_links
def test_found_through_an_outside_directory_link_into_cwd_roots_is_refused(tmp_path):
    # outside/bin -> repo/d, and repo/d/python3 -> the interpreter.
    repo, outside = tmp_path / "repo", tmp_path / "outside"
    (repo / "d").mkdir(parents=True)
    outside.mkdir()
    os.symlink(PY, repo / "d" / "python3")
    os.symlink(repo / "d", outside / "bin")
    with pytest.raises(ValueError, match="starting it looks up a link in"):
        SafeCommandRunner(
            {"py": ExecRule(executable=str(outside / "bin" / "python3"))}, cwd_roots=[str(repo)]
        )


@posix_links
def test_link_chain_outside_cwd_roots_still_runs(tmp_path):
    repo, outside = tmp_path / "repo", tmp_path / "outside"
    repo.mkdir()
    outside.mkdir()
    os.symlink(PY, outside / "py")
    runner = SafeCommandRunner(
        {"py": ExecRule(executable=str(outside / "py"))}, cwd_roots=[str(repo)]
    )
    assert runner.run("py", ["-c", "print(7)"], cwd=str(repo)).stdout.strip() == "7"


@pytest.mark.skipif(os.name == "posix", reason="the non-POSIX directory check")
def test_off_posix_a_link_in_cwd_roots_is_refused_without_a_prefix(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _symlink_or_skip(PY, repo / os.path.basename(PY))
    with pytest.raises(ValueError, match="starting it looks up a link in"):
        SafeCommandRunner(
            {"py": ExecRule(executable=str(repo / os.path.basename(PY)))}, cwd_roots=[str(repo)]
        )


@pytest.mark.skipif(os.name == "posix", reason="the non-POSIX directory check")
def test_off_posix_directory_check_runs_without_a_prefix(tmp_path, monkeypatch):
    # A found name whose directory is inside cwd_roots is refused even when its realpath is
    # outside, with network='inherit' (a link, simulated where symlinks need a privilege).
    repo = tmp_path / "repo"
    repo.mkdir()
    link = str(repo / "py")
    monkeypatch.setattr(runner_mod, "_find_executable", lambda name: link)
    monkeypatch.setattr(runner_mod, "_uses_cygwin_runtime", lambda path: False)
    real = os.path.realpath
    monkeypatch.setattr(runner_mod.os.path, "realpath", lambda p: PY if p == link else real(p))
    with pytest.raises(ValueError, match="starting it looks up a link in"):
        SafeCommandRunner({"py": ExecRule(executable="py")}, cwd_roots=[str(repo)])


# [26] network='none' does not cover AF_VSOCK; the docs must not promise "no network at all".


def test_no_network_docs_name_the_vsock_gap():
    init_doc = SafeCommandRunner.__init__.__doc__ or ""
    assert "no network at all" not in init_doc
    assert "AF_VSOCK" in init_doc
    assert "AF_VSOCK" in (runner_mod._no_network_prefix.__doc__ or "")
    network = SANDBOX_MD.read_text(encoding="utf-8").split("### Network", 1)[1]
    network = network.split("\n## ", 1)[0]
    assert "AF_VSOCK" in network and "seccomp" in network


# [32] The example Grep rule must not take a glob: any matching rg glob overrides .gitignore.


@pytest.fixture(autouse=True)
def _no_dns(monkeypatch):
    monkeypatch.setattr(claude_code, "_default_resolver", lambda host: ["93.184.215.14"])


def _guard(project: Path) -> Policy:
    text = EXAMPLE.read_text(encoding="utf-8").replace("/home/me/project", project.as_posix())
    data = yaml.safe_load(text)
    data["files"]["deny_patterns"].append(r"(service-account|credentials)\.json$")
    return Policy.from_dict(data)


def _pre(tool: str, **tool_input) -> dict:
    return {
        "hook_event_name": "PreToolUse",
        "session_id": "s1",
        "tool_name": tool,
        "tool_input": tool_input,
        "tool_use_id": "toolu_1",
    }


def test_grep_glob_cannot_reach_a_git_ignored_non_dot_file(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    subprocess.run(["git", "init", "-q", str(project)], check=False, capture_output=True)  # noqa: S603, S607
    (project / ".gitignore").write_text("credentials.json\nservice-account.json\n")
    (project / "credentials.json").write_text('{"k": "ZZMARK-not-a-real-key"}')
    guard, state = _guard(project), tmp_path / "state"
    proj = str(project)
    assert (
        handle(_pre("Read", file_path=str(project / "credentials.json")), guard, state).exit_code
        == BLOCK
    )
    for glob in (
        "[!.]*.json", "**/[!.]*.json", "src/[!.]*.toml", "[!.]*.yaml", "credentials.json",
        "[!.]*.py", "*.json",
    ):  # fmt: skip
        result = handle(_pre("Grep", pattern="ZZMARK", path=proj, glob=glob), guard, state)
        assert result.exit_code == BLOCK, glob
    # Filtering by type does not override .gitignore, so ordinary searches still run.
    assert handle(_pre("Grep", pattern="x", path=proj, type="json"), guard, state).exit_code == 0
    assert handle(_pre("Grep", pattern="x", path=proj), guard, state).exit_code == 0
