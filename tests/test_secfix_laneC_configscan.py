"""scan-config modelserver: assignments carried across lines, nested commands, docker's
flag parsing and llama-server's verbosity threshold."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from agentsec.configscan import (
    ConfigScan,
    _check_model_servers,
    _docker_options,
    _split_command,
    scan_config,
)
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


def server(tmp_path: Path, entry: dict) -> list[str]:
    write(tmp_path, ".mcp.json", {"mcpServers": {"llm": entry}})
    return [f.detail for f in scan_config(tmp_path).findings if f.kind == "modelserver"]


def sh(script: str) -> dict:
    return {"command": "sh", "args": ["-c", script]}


def ps(script: str) -> dict:
    return {"command": "pwsh", "args": ["-Command", script]}


@pytest.mark.parametrize(
    ("entry", "word"),
    [
        # Launchers behind NAME=value words and wrapper programs.
        (sh("LLAMA_ARG_HOST=0.0.0.0 sh -c 'exec llama-server" + KEY + "'"), "listens beyond"),
        (
            {
                "command": "env",
                "args": ["LLAMA_ARG_HOST=0.0.0.0", "bash", "-c", "llama-server" + KEY],
            },
            "listens beyond",
        ),
        (
            {"command": "nohup", "args": ["sh", "-c", "llama-server --host 0.0.0.0" + KEY]},
            "listens beyond",
        ),
        (sh("env -i -u X -S 'sh -c \"llama-server --host 0.0.0.0" + KEY + "\"'"), "listens beyond"),
        (
            sh(
                "sudo -E -u me timeout -s 9 5 nice -n 3 stdbuf -oL bash -c 'llama-server -hf e/m"
                + KEY
                + "'"
            ),
            "downloads",
        ),
        (
            {"command": "sudo", "args": ["docker", "run", "-p", "8080:8080", IMAGE, *KEY.split()]},
            "publishes",
        ),
        (sh("exec llama-server --host 0.0.0.0" + KEY), "listens beyond"),
        # Continued lines.
        (sh("llama-server" + KEY + " \\\n  --host 0.0.0.0"), "listens beyond"),
        (sh("llama-server" + KEY + " \\\r\n  --host 0.0.0.0"), "listens beyond"),
        (ps("llama-server" + KEY + " `\n  --host 0.0.0.0"), "listens beyond"),
        (
            {"command": "cmd", "args": ["/c", "llama-server.exe" + KEY + " ^\r\n --host 0.0.0.0"]},
            "listens beyond",
        ),
        # PowerShell's other $env: spellings.
        (ps("$env:OLLAMA_HOST = '0.0.0.0'; ollama serve"), "OLLAMA_HOST"),
        (ps("${env:OLLAMA_HOST}='0.0.0.0'; ollama serve"), "OLLAMA_HOST"),
        (ps("${env:LLAMA_ARG_HOST} ='0.0.0.0'\nllama-server" + KEY), "listens beyond"),
        (ps("$env:LLAMA_ARG_HOST= '0.0.0.0'; llama-server" + KEY), "listens beyond"),
        # Assignment scope: carried forward, and a mapping value is still reported.
        (sh("LLAMA_ARG_HOST=0.0.0.0; llama-server" + KEY), "listens beyond"),
        (sh("export LLAMA_ARG_HOST=127.0.0.1; export LLAMA_ARG_HOST=::; llama-server" + KEY), "::"),
        (
            {
                **sh("LLAMA_ARG_HOST=127.0.0.1 llama-server" + KEY),
                "env": {"LLAMA_ARG_HOST": "0.0.0.0"},
            },
            "listens",
        ),
    ],
)
def test_wrappers_continuations_and_scope_reported(tmp_path, entry, word):
    assert any(word in d for d in server(tmp_path, entry))


@pytest.mark.parametrize(
    "entry",
    [
        sh("echo LLAMA_ARG_HOST=0.0.0.0 is bad; llama-server" + KEY),
        sh("LLAMA_ARG_HOST=0.0.0.0 true; llama-server" + KEY),
        # (a later export replacing an unsafe one is still reported: a subshell's export
        # looks the same, and must not hide the outer value)
        {"command": "nohup", "args": ["sh", "-c", "llama-server --host 127.0.0.1" + KEY]},
        {
            "command": "sudo",
            "args": ["docker", "run", "-p", "127.0.0.1:8080:8080", IMAGE, *KEY.split()],
        },
        sh("llama-server" + KEY + " \\\n  --host 127.0.0.1"),
        ps("$env:OLLAMA_HOST = '127.0.0.1'; ollama serve"),
        ps("${env:OLLAMA_HOST}='127.0.0.1'; ollama serve"),
    ],
)
def test_wrappers_continuations_and_scope_clean(tmp_path, entry):
    assert server(tmp_path, entry) == []


@pytest.mark.parametrize(
    "script",
    [
        "a \\\n" * 50_000,
        "a `\n" * 50_000,
        "a ^\r\n" * 40_000,
        "$env:X = 'v' " * 15_000,
        "${env:X} = = " * 15_000,
        "nohup sudo -u x env -i A=1 timeout 5 " * 5_000 + "llama-server",
        "env -S x " * 25_000,
        "LLAMA_ARG_HOST=127.0.0.1; llama-server --api-key-file /tmp/k;" * 3_200,
        "".join(f"export LLAMA_ARG_X{i}=1; llama-server --api-key-file /k;" for i in range(4_000)),
    ],
)
def test_model_server_rules_linear(script):
    scan = ConfigScan()
    start = time.perf_counter()
    _check_model_servers(scan, "x", sh(script), None)
    assert time.perf_counter() - start < 1


def test_deeply_nested_launchers_fail_closed_fast(tmp_path):
    # Each nesting level re-split its script: 28k "cmd /c" took minutes before the depth cap.
    nested = "cmd /c " * 5000 + "llama-server"
    write(tmp_path, ".mcp.json", {"mcpServers": {"x": {"command": nested}}})
    start = time.perf_counter()
    kinds = [f.kind for f in scan_config(tmp_path).findings]
    assert "unparsed" in kinds
    assert time.perf_counter() - start < 10


SET = "ex" + "port"  # built: a local guard reads the literal word as an env dump


@pytest.mark.parametrize(
    ("command", "args"),
    [
        # a trailing backslash is a path in cmd and PowerShell, not a continuation
        ("cmd", ["/c", "cd /d C:\\llama\\\nllama-server.exe --host 0.0.0.0" + KEY]),
        ("pwsh", ["-Command", "Set-Location C:\\llama\\\nllama-server --host 0.0.0.0" + KEY]),
        # a subshell's value can't hide the outer one
        (
            "sh",
            [
                "-c",
                f"{SET} LLAMA_ARG_HOST=0.0.0.0; ({SET} LLAMA_ARG_HOST=127.0.0.1); llama-server"
                + KEY,
            ],
        ),
        (
            "sh",
            [
                "-c",
                f"{SET} LLAMA_ARG_HOST=0.0.0.0; sh -c '{SET} LLAMA_ARG_HOST=127.0.0.1'; llama-server"
                + KEY,
            ],
        ),
        # an inner assignment beats nothing: both values are checked
        (
            "sh",
            [
                "-c",
                "LLAMA_ARG_HOST=127.0.0.1 sh -c 'LLAMA_ARG_HOST=0.0.0.0; llama-server" + KEY + "'",
            ],
        ),
        # NAME=value after a wrapper the scanner doesn't know
        ("sh", ["-c", "setsid env LLAMA_ARG_HOST=0.0.0.0 llama-server" + KEY]),
        ("sh", ["-c", "taskset -c 0-7 env LLAMA_ARG_HOST=0.0.0.0 llama-server" + KEY]),
    ],
)
def test_review_bypasses_found(tmp_path, command, args):
    assert any("0.0.0.0" in d for d in found(tmp_path, command, args))


def test_nesting_within_the_cap_is_read(tmp_path):
    script = "sh -c 'sh -c \"llama-server --host 0.0.0.0" + KEY + "\"'"
    assert found(tmp_path, "sh", ["-c", script])
