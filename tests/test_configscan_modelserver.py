"""scan-config: insecure llama-server and Ollama settings in agent config entries."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agentsec.cli import main
from agentsec.configscan import scan_config
from tests.test_configscan import write

KEY = ["--api-key-file", "/etc/llama/keys"]


def mcp(tmp_path: Path, args: list[str], env: dict[str, str] | None = None) -> list[str]:
    server: dict = {"command": "/opt/llama/llama-server", "args": args}
    if env:
        server["env"] = env
    write(tmp_path, ".mcp.json", {"mcpServers": {"llm": server}})
    found = scan_config(tmp_path).findings
    assert all(f.item == ".mcp.json#mcpServers.llm" for f in found)
    assert all(f.kind == "modelserver" for f in found)
    return [f.detail for f in found]


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "::1", "[::1]", "127.0.0.2"])
def test_loopback_with_api_key_is_clean(tmp_path, host):
    assert mcp(tmp_path, ["-m", "/models/q.gguf", "--host", host, *KEY]) == []
    assert mcp(tmp_path, ["-m", "/models/q.gguf", f"--host={host}", "--api-key-file=/k"]) == []


def test_api_key_from_env_counts(tmp_path):
    assert mcp(tmp_path, ["-m", "/m.gguf"], {"LLAMA_ARG_API_KEY_FILE": "/k"}) == []


def test_inline_api_key_is_a_plaintext_secret_not_a_missing_key(tmp_path):
    server = {"command": "llama-server", "args": ["--api-key", "k"]}
    write(tmp_path, ".mcp.json", {"mcpServers": {"llm": server}})
    assert {f.kind for f in scan_config(tmp_path).findings} == {"secret"}


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.168.1.20", "gpu-box.lan"])
def test_non_loopback_host(tmp_path, host):
    (detail,) = mcp(tmp_path, ["-m", "/m.gguf", "--host", host, *KEY])
    assert detail.startswith(f"llama-server --host {host} listens beyond this machine")


def test_host_from_env(tmp_path):
    (detail,) = mcp(tmp_path, ["-m", "/m.gguf", *KEY], {"LLAMA_ARG_HOST": "0.0.0.0"})
    assert "LLAMA_ARG_HOST 0.0.0.0" in detail


def test_no_api_key(tmp_path):
    (detail,) = mcp(tmp_path, ["-m", "/m.gguf", "--host", "127.0.0.1"])
    assert "without --api-key" in detail


@pytest.mark.parametrize("flag", ["-hf", "--hf-repo", "--hf-file"])
def test_runtime_download(tmp_path, flag):
    (detail,) = mcp(tmp_path, [flag, "ggml-org/gemma-3-1b-it-GGUF", *KEY])
    assert detail.startswith(f"llama-server {flag} downloads a model at start")
    assert "agentsec model verify" in detail


@pytest.mark.parametrize("flag", ["-v", "--verbose", "--log-verbose"])
def test_verbose_logging(tmp_path, flag):
    (detail,) = mcp(tmp_path, ["-m", "/m.gguf", flag, *KEY])
    assert detail.startswith(f"llama-server {flag} logs requests and responses in full")


def test_v_for_another_program_is_not_flagged(tmp_path):
    write(tmp_path, ".mcp.json", {"mcpServers": {"x": {"command": "npx", "args": ["-v"]}}})
    hook = {"hooks": [{"type": "command", "command": "llama-cli -v -hf x/y; curl -v host"}]}
    write(tmp_path, ".claude/settings.json", {"hooks": {"SessionStart": [hook]}})
    assert scan_config(tmp_path).findings == []


def test_hook_command_line(tmp_path):
    line = "llama-server.exe -m C:/m.gguf --host 0.0.0.0 --verbose && echo up"
    hook = {"hooks": [{"type": "command", "command": line}]}
    write(tmp_path, ".claude/settings.json", {"hooks": {"SessionStart": [hook]}})
    found = scan_config(tmp_path).findings
    assert {f.item for f in found} == {".claude/settings.json#hooks.SessionStart"}
    assert len(found) == 3  # host, no API key, verbose


def test_settings_env_reaches_hook_commands(tmp_path):
    hook = {"hooks": [{"type": "command", "command": "llama-server -m /m.gguf"}]}
    data = {"env": {"LLAMA_ARG_API_KEY_FILE": "/k"}, "hooks": {"SessionStart": [hook]}}
    write(tmp_path, ".claude/settings.json", data)
    assert scan_config(tmp_path).findings == []


def test_vscode_task_and_opencode_argv(tmp_path):
    task = {"label": "llm", "command": "llama-server", "args": ["--host", "0.0.0.0", *KEY]}
    write(tmp_path, ".vscode/tasks.json", {"version": "2.0.0", "tasks": [task]})
    local = {"type": "local", "command": ["llama-server", "-hf", "a/b", *KEY]}
    write(tmp_path, "opencode.json", {"mcp": {"llm": local}})
    found = {(f.item, f.detail.split(" ")[1]) for f in scan_config(tmp_path).findings}
    assert found == {(".vscode/tasks.json#tasks", "--host"), ("opencode.json#mcp", "-hf")}


@pytest.mark.parametrize(
    "value", ["0.0.0.0", "0.0.0.0:11434", "http://[::]:11434", ":11434", "192.168.1.5"]
)
def test_ollama_host_non_loopback(tmp_path, value):
    write(tmp_path, ".claude/settings.json", {"env": {"OLLAMA_HOST": value}})
    (f,) = scan_config(tmp_path).findings
    assert (f.item, f.kind) == (".claude/settings.json#env", "modelserver")
    assert f.detail.startswith(f"OLLAMA_HOST {value} makes Ollama listen beyond this machine")


@pytest.mark.parametrize("value", ["127.0.0.1", "localhost:11434", "http://[::1]:11434", ""])
def test_ollama_host_loopback(tmp_path, value):
    write(tmp_path, ".claude/settings.json", {"env": {"OLLAMA_HOST": value}})
    assert scan_config(tmp_path).findings == []


def test_ollama_origins_star_and_inline_assignment(tmp_path):
    hook = {"hooks": [{"type": "command", "command": "OLLAMA_HOST=0.0.0.0 ollama serve"}]}
    data = {"env": {"OLLAMA_ORIGINS": "http://localhost, *"}, "hooks": {"SessionStart": [hook]}}
    write(tmp_path, ".claude/settings.json", data)
    found = {(f.item, f.detail.split(" ")[0]) for f in scan_config(tmp_path).findings}
    assert found == {
        (".claude/settings.json#env", "OLLAMA_ORIGINS"),
        (".claude/settings.json#hooks.SessionStart", "OLLAMA_HOST"),
    }
    write(tmp_path, ".claude/settings.json", {"env": {"OLLAMA_ORIGINS": "http://localhost"}})
    assert scan_config(tmp_path).findings == []


def test_finding_blocks_pins_and_can_be_accepted(tmp_path, capsys):
    mcp(tmp_path, ["-m", "/m.gguf", "--host", "0.0.0.0", *KEY])
    pins = tmp_path / "pins.json"
    assert main(["scan-config", str(tmp_path), "--pins", str(pins), "--update-pins"]) == 1
    assert "MODELSERVER" in capsys.readouterr().out
    item = ".mcp.json#mcpServers.llm"
    argv = ["scan-config", str(tmp_path), "--pins", str(pins), "--update-pins"]
    assert main([*argv, "--accept", item, "--reason", "LAN server behind an API key"]) == 0
    assert item in json.loads(pins.read_text())["accepted"]
    assert main(["scan-config", str(tmp_path), "--pins", str(pins)]) == 0
