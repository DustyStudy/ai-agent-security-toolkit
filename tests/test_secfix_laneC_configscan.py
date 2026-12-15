"""scan-config modelserver: assignments carried across lines, nested commands, docker's
flag parsing and llama-server's verbosity threshold."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from agentsec.configscan import _docker_options, _split_command, scan_config
from tests.test_configscan import write

KEY = " --api-key-file /etc/llama/keys"
IMAGE = "ghcr.io/ggml-org/llama.cpp:server"


def found(tmp_path: Path, command: str, args: list[str]) -> list[str]:
    write(tmp_path, ".mcp.json", {"mcpServers": {"llm": {"command": command, "args": args}}})
    return [f.detail for f in scan_config(tmp_path).findings if f.kind == "modelserver"]


@pytest.mark.parametrize(
    ("command", "args", "word"),
    [
        ("sh", ["-c", "export LLAMA_ARG_HF_REPO=evil/m; llama-server" + KEY], "downloads"),
        ("sh", ["-c", "export LLAMA_ARG_HOST=0.0.0.0 && llama-server" + KEY], "listens beyond"),
        ("bash", ["-c", "declare -x LLAMA_ARG_TOOLS=all\nllama-server" + KEY], "agent tools"),
        ("cmd", ["/c", "set LLAMA_ARG_HOST=0.0.0.0&& llama-server.exe" + KEY], "listens beyond"),
        ("pwsh", ["-Command", "$env:OLLAMA_HOST='0.0.0.0'; ollama serve"], "OLLAMA_HOST"),
        ("pwsh", ["-Command", '$Env:OLLAMA_ORIGINS="*"; ollama serve'], "OLLAMA_ORIGINS"),
        ("pwsh", ["-Command", "$env:LLAMA_ARG_HOST='0.0.0.0'; llama-server" + KEY], "listens"),
        ("sh", ["-c", "(llama-server --host 0.0.0.0" + KEY + ")"], "listens beyond"),
        ("sh", ["-c", "echo `llama-server -hf evil/m" + KEY + "`"], "downloads"),
        ("sh", ["-c", "x=$(llama-server -hf evil/m" + KEY + ")"], "downloads"),
        ("docker", ["run", "-p8080:8080", IMAGE, *KEY.split()], "publishes"),
        ("docker", ["run", "-dp", "8080:8080", IMAGE, *KEY.split()], "publishes"),
        ("docker", ["run", "-dP", IMAGE, *KEY.split()], "publishes"),
        ("docker", ["run", "--publish=8080:8080", IMAGE, *KEY.split()], "publishes"),
        ("docker", ["run", "--env=LLAMA_ARG_HF_REPO=e/m", IMAGE, *KEY.split()], "downloads"),
        ("docker", ["run", "-e=LLAMA_ARG_HF_REPO=e/m", IMAGE, *KEY.split()], "downloads"),
        ("docker", ["run", "-eLLAMA_ARG_HF_REPO=e/m", IMAGE, *KEY.split()], "downloads"),
        ("docker", ["run", "-de", "LLAMA_ARG_HF_REPO=e/m", IMAGE, *KEY.split()], "downloads"),
        ("docker", ["run", "-eOLLAMA_HOST=0.0.0.0", "ollama/ollama"], "OLLAMA_HOST"),
        ("sh", ["-c", "docker run -v $(pwd)/m:/m -p 8080:8080 " + IMAGE + KEY], "publishes"),
        ("llama-server", ["-lv", "4", *KEY.split()], "-lv logs"),
        ("llama-server", ["--verbosity=4", *KEY.split()], "--verbosity logs"),
        ("llama-server", ["--log-verbosity", "debug", *KEY.split()], "--log-verbosity logs"),
        ("sh", ["-c", "LLAMA_ARG_LOG_VERBOSITY=5 llama-server" + KEY], "LLAMA_ARG_LOG_VERBOSITY"),
    ],
)
def test_reported(tmp_path, command, args, word):
    assert any(word in d for d in found(tmp_path, command, args))


@pytest.mark.parametrize(
    ("command", "args"),
    [
        ("sh", ["-c", "LLAMA_ARG_HOST=127.0.0.1 llama-server" + KEY]),
        ("sh", ["-c", "export LLAMA_ARG_HOST=127.0.0.1; llama-server" + KEY]),
        ("sh", ["-c", "(llama-server --host 127.0.0.1" + KEY + ")"]),
        ("docker", ["run", "-p127.0.0.1:8080:8080", IMAGE, *KEY.split()]),
        ("docker", ["run", "-dp", "127.0.0.1:8080:8080", "-v", "/m:/m", IMAGE, *KEY.split()]),
        ("llama-server", ["-lv", "0", *KEY.split()]),
        ("llama-server", ["-lv", "3", *KEY.split()]),
        ("llama-server", ["--verbosity=003", *KEY.split()]),
        ("pwsh", ["-Command", "$env:OLLAMA_HOST='127.0.0.1'; ollama serve"]),
    ],
)
def test_clean(tmp_path, command, args):
    assert found(tmp_path, command, args) == []


def test_nested_lines_keep_outer_words():
    assert _split_command("a $(b c) d; `e` (f)") == [["b", "c"], ["a", "d"], ["e"], ["f"]]
    assert _split_command("echo '(x)' \"`y`\"") == [["echo", "(x)", "`y`"]]
    assert _split_command("(a (b") == [["b"], ["a"]]  # unclosed: still read


def test_docker_options():
    assert _docker_options(["-itp8080:80", "-v", "-p", "-P", "--env", "A=1"]) == [
        ("-i", ""),
        ("-t", ""),
        ("-p", "8080:80"),
        ("-v", "-p"),
        ("-P", ""),
        ("--env", "A=1"),
    ]


@pytest.mark.parametrize(
    "text",
    ["(" * 200_000, "$(" * 100_000, "`" * 200_000, "a=" * 100_000, "'(" * 100_000, "$" * 200_000],
)
def test_linear_on_long_lines(text):
    start = time.perf_counter()
    _split_command(text)
    _docker_options(["-" + "d" * 200_000, "-" * 200_000])
    assert time.perf_counter() - start < 1
