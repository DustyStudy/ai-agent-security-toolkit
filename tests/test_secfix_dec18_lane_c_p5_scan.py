"""Dec 18 lane C pass 5: docker global options and create; workflow actions, services, matrix."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agentsec.configscan import scan_config

IMAGE = "ghcr.io/ggml-org/llama.cpp:server"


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
