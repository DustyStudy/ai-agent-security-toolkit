"""Dec 18 lane C pass 5: docker global options and create; workflow actions, services, matrix."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agentsec.configscan import scan_config
from agentsec.workflowscan import scan_workflows

IMAGE = "ghcr.io/ggml-org/llama.cpp:server"

WF_HEAD = """on:
  issue_comment:
    types: [created]
permissions:
  contents: write
jobs:
  triage:
    runs-on: ubuntu-latest
"""
STEP_ENV = """        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
          BODY: ${{ github.event.comment.body }}
"""


def _workflow(tmp_path: Path, job: str, files: dict[str, str] | None = None) -> list[str]:
    wf = tmp_path / ".github/workflows/a.yml"
    wf.parent.mkdir(parents=True)
    wf.write_text(WF_HEAD + job, encoding="utf-8")
    for name, text in (files or {}).items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text, encoding="utf-8")
    return [f.detail for f in scan_workflows(tmp_path) if f.kind == "agent_untrusted_input"]


LOCAL = "    steps:\n      - uses: ./.github/actions/agent\n" + STEP_ENV
DOCKER_AGENT = 'FROM base:1\nENTRYPOINT ["sh","-c","claude -p \\"$BODY\\""]\n'


def test_local_action_with_only_a_dockerfile_is_read(tmp_path):
    found = _workflow(tmp_path, LOCAL, {".github/actions/agent/Dockerfile": DOCKER_AGENT})
    assert found and "Dockerfile: claude" in found[0]


@pytest.mark.parametrize("name", ["Action.yml", "ACTION.YAML", "dockerfile"])
def test_local_action_file_in_another_case_is_not_checked(tmp_path, name):
    files = {f".github/actions/agent/{name}": "runs:\n  using: composite\n  steps: []\n"}
    found = _workflow(tmp_path, LOCAL, files)
    assert found and "not checked" in found[0]


@pytest.mark.parametrize(
    "files",
    [
        {".github/actions/agent/Dockerfile": 'FROM base:1\nENTRYPOINT ["make", "lint"]\n'},
        {".github/actions/agent/README.md": "notes"},
        {".github/actions/agent/action.yml": "runs:\n  using: composite\n  steps: []\n"},
    ],
)
def test_local_action_near_misses_stay_clean(tmp_path, files):
    assert _workflow(tmp_path, LOCAL, files) == []


SERVICE = """    services:
      agent:
        image: {image}
        env:
          ANTHROPIC_API_KEY: ${{{{ secrets.ANTHROPIC_API_KEY }}}}
          BODY: ${{{{ github.event.comment.body }}}}
    steps:
      - run: sleep 600
"""


@pytest.mark.parametrize(
    "job",
    [
        SERVICE.format(image="ghcr.io/example/claude-runner:1"),
        "    container: ghcr.io/example/codex:1\n    steps:\n      - run: make\n",
        "    container:\n      image: base:1\n      options: --entrypoint claude\n"
        "    steps:\n      - run: make\n",
    ],
)
def test_services_and_container_are_read(tmp_path, job):
    found = _workflow(tmp_path, job)
    assert found and ("services.agent" in found[0] or "container" in found[0])


def test_ordinary_services_stay_clean(tmp_path):
    assert _workflow(tmp_path, SERVICE.format(image="postgres:16")) == []


def test_gated_job_service_stays_clean(tmp_path):
    job = "    if: github.event.comment.author_association == 'OWNER'\n"
    job += SERVICE.format(image="ghcr.io/example/claude-runner:1")
    assert _workflow(tmp_path, job) == []


MATRIX = (
    """    strategy:
      matrix:
        {matrix}
    steps:
      - run: ${{{{ {ref} }}}} -p "$BODY"
"""
    + STEP_ENV
)


@pytest.mark.parametrize(
    ("matrix", "ref"),
    [
        ("tool: [claude]", "matrix.tool"),
        ("tool: [make, gemini]", "matrix.TOOL"),
        ("os: [ubuntu]\n        include:\n          - tool: aider", "matrix.tool"),
    ],
)
def test_matrix_values_are_read_into_run(tmp_path, matrix, ref):
    assert _workflow(tmp_path, MATRIX.format(matrix=matrix, ref=ref))


@pytest.mark.parametrize(
    ("matrix", "ref"),
    [
        ("tool: [make]\n        other: [claude]", "matrix.tool"),
        ("tool: [claude]", "matrix.os"),
    ],
)
def test_matrix_near_misses_stay_clean(tmp_path, matrix, ref):
    assert _workflow(tmp_path, MATRIX.format(matrix=matrix, ref=ref)) == []


def _modelserver(tmp_path: Path, argv: list[str]) -> list[str]:
    cfg = {"mcpServers": {"m": {"command": argv[0], "args": argv[1:]}}}
    (tmp_path / ".mcp.json").write_text(json.dumps(cfg), encoding="utf-8")
    return [f.detail for f in scan_config(tmp_path).findings if f.kind == "modelserver"]


@pytest.mark.parametrize(
    "argv",
    [
        ["docker", "--config", "run", "run", "-p", "8080:8080", IMAGE, "--api-key-file", "/k"],
        ["docker", "-l", "info", "--config", "run", "container", "run", "-p", "8080:8080", IMAGE],
        ["docker", "--context=run", "run", "-p", "8080:8080", IMAGE, "--api-key-file", "/k"],
        ["podman", "--unknown-opt", "run", "run", "-p", "8080:8080", IMAGE],
        ["docker", "--unknown-switch", "run", "-p", "8080:8080", IMAGE],
        ["sh", "-c", f"docker create --name llm -p 8080:8080 {IMAGE} && docker start -a llm"],
        ["docker", "container", "create", "-p", "8080:8080", IMAGE],
    ],
)
def test_docker_global_options_and_create_are_read(tmp_path, argv):
    assert any("container publishes" in d for d in _modelserver(tmp_path, argv))


@pytest.mark.parametrize(
    "argv",
    [
        ["docker", "run", "-p", "127.0.0.1:8080:8080", IMAGE, "--api-key-file", "/k"],
        [
            "docker",
            "--config",
            "/c",
            "run",
            "-p",
            "127.0.0.1:8080:8080",
            IMAGE,
            "--api-key-file",
            "/k",
        ],
        ["docker", "start", "run"],
        ["docker", "run", "-p", "8080:8080", "nginx"],
        ["docker", "compose", "run", "-p", "8080:8080", "web"],
    ],
)
def test_normal_docker_lines_are_unchanged(tmp_path, argv):
    assert not any("container publishes" in d for d in _modelserver(tmp_path, argv))
