"""scan-config: insecure llama-server and Ollama settings in agent config entries."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agentsec.cli import main
from agentsec.configscan import (
    ConfigFinding,
    ConfigItem,
    ConfigScan,
    acceptance,
    load_accepted,
    scan_config,
    split_accepted,
)
from tests.test_configscan import write

# --no-prefill-assistant: each test sees only the finding it is about (see test_prefill_*).
KEY = ["--api-key-file", "/etc/llama/keys", "--no-prefill-assistant"]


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
    assert "without a non-empty --api-key" in detail


@pytest.mark.parametrize("flag", ["-hf", "--hf-repo", "--hf-file"])
def test_runtime_download(tmp_path, flag):
    (detail,) = mcp(tmp_path, [flag, "ggml-org/gemma-3-1b-it-GGUF", *KEY])
    assert detail.startswith(f"llama-server {flag} downloads a model at start")
    assert "check the hash before each start" in detail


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
    assert len(found) == 4  # host, no API key, prefill, verbose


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


# Review fixes on PR 267.


def two_kinds() -> ConfigScan:
    scan = ConfigScan()
    scan.items["x"] = ConfigItem("x", "mcp_server", "fp", "")
    scan.findings += [
        ConfigFinding("x", "injection", "score 0.9"),
        ConfigFinding("x", "modelserver", "llama-server ..."),
    ]
    return scan


@pytest.mark.parametrize("kind", ["injection", "modelserver"])
def test_acceptance_waives_only_the_kinds_it_names(kind):
    blocking, waived = split_accepted(two_kinds(), {"x": acceptance("fp", "ok", (kind,))})
    assert [f.kind for f in waived] == [kind]
    assert {f.kind for f in blocking} == {"injection", "modelserver"} - {kind}


def test_old_acceptance_record_waives_injection_only(tmp_path):
    record = {"fingerprint": "fp", "reason": "ok", "accepted_at": "2026-01-01T00:00:00+00:00"}
    pins = tmp_path / "p.json"
    pins.write_text(json.dumps({"version": 2, "items": {"x": "fp"}, "accepted": {"x": record}}))
    blocking, waived = split_accepted(two_kinds(), load_accepted(pins))
    assert [f.kind for f in waived] == ["injection"]
    assert [f.kind for f in blocking] == ["modelserver"]


def test_unknown_accepted_kind_is_refused(tmp_path):
    record = acceptance("fp", "ok") | {"kinds": "secret"}
    pins = tmp_path / "p.json"
    pins.write_text(json.dumps({"version": 2, "items": {"x": "fp"}, "accepted": {"x": record}}))
    with pytest.raises(ValueError, match="kinds"):
        load_accepted(pins)


@pytest.mark.parametrize(
    "server",
    [
        {
            "command": "sh",
            "args": ["-c", "llama-server --host 0.0.0.0 --api-key-file /k --no-prefill-assistant"],
        },
        {
            "command": "bash -lc 'llama-server --host 0.0.0.0 --api-key-file /k --no-prefill-assistant'"
        },
        {
            "command": "cmd",
            "args": ["/c", "llama-server --host 0.0.0.0 --api-key-file /k --no-prefill-assistant"],
        },
        {
            "command": 'cmd.exe /C "llama-server --host 0.0.0.0 --api-key-file /k --no-prefill-assistant"'
        },
        {
            "command": "pwsh",
            "args": [
                "-Command",
                "llama-server --host 0.0.0.0 --api-key-file /k --no-prefill-assistant",
            ],
        },
        {
            "command": "powershell -c llama-server --host 0.0.0.0 --api-key-file /k --no-prefill-assistant"
        },
    ],
)
def test_shell_launchers_are_read(tmp_path, server):
    write(tmp_path, ".mcp.json", {"mcpServers": {"llm": server}})
    (f,) = scan_config(tmp_path).findings
    assert f.detail.startswith("llama-server --host 0.0.0.0 listens beyond")


DOCKER = ["run", "--rm", "-v", "/models:/models"]
IMAGE = "ghcr.io/ggml-org/llama.cpp:server-cuda"


def docker(tmp_path, args):
    write(tmp_path, ".mcp.json", {"mcpServers": {"llm": {"command": "docker", "args": args}}})
    return [f.detail for f in scan_config(tmp_path).findings]


def test_docker_llama_server_image(tmp_path):
    args = ["run", "-p", "8080:8080", "ghcr.io/ggml-org/llama.cpp:server", "--host", "0.0.0.0"]
    args.append("--no-prefill-assistant")
    details = docker(tmp_path, args)
    assert len(details) == 2
    assert details[0].startswith("llama-server container publishes 8080:8080 beyond")
    assert "without a non-empty --api-key" in details[1]


@pytest.mark.parametrize(
    "publish", [["-p", "127.0.0.1:8080:8080"], ["--publish=[::1]:80:8080"], []]
)
def test_docker_published_on_loopback_with_key_is_clean(tmp_path, publish):
    args = [*DOCKER, *publish, IMAGE, "--host", "0.0.0.0", *KEY]
    assert docker(tmp_path, args) == []


@pytest.mark.parametrize("publish", [["-P"], ["--publish", "0.0.0.0:8080:8080"]])
def test_docker_published_everywhere(tmp_path, publish):
    (detail,) = docker(tmp_path, [*DOCKER, *publish, IMAGE, *KEY])
    assert detail.startswith("llama-server container publishes")


def test_docker_env_key_and_other_images(tmp_path):
    args = [*DOCKER, "-e", "LLAMA_API_KEY=k", IMAGE, "-m", "/models/m.gguf"]
    assert docker(tmp_path, args) == []
    assert docker(tmp_path, [*DOCKER, "-p", "80:80", "nginx", "--host", "0.0.0.0"]) == []


@pytest.mark.parametrize(
    "server",
    [
        {"command": "echo", "description": "example: llama-server --host 0.0.0.0"},
        {"command": "echo 'hello; llama-server --host 0.0.0.0'"},
        {"command": "echo", "args": ["a | llama-server --host 0.0.0.0"]},
    ],
)
def test_text_and_quoted_separators_are_not_commands(tmp_path, server):
    write(tmp_path, ".mcp.json", {"mcpServers": {"x": server}})
    assert scan_config(tmp_path).findings == []


def test_inline_assignment_overrides_entry_env(tmp_path):
    server = {"command": "OLLAMA_HOST=0.0.0.0 ollama serve", "env": {"OLLAMA_HOST": "127.0.0.1"}}
    write(tmp_path, ".mcp.json", {"mcpServers": {"o": server}})
    (f,) = scan_config(tmp_path).findings
    assert f.detail.startswith("OLLAMA_HOST 0.0.0.0")
    server = {"command": "LLAMA_ARG_HOST=0.0.0.0 llama-server -m /m", "env": {"LLAMA_API_KEY": "x"}}
    server["env"]["LLAMA_ARG_HOST"] = "127.0.0.1"
    write(tmp_path, ".mcp.json", {"mcpServers": {"o": server}})
    assert any("LLAMA_ARG_HOST 0.0.0.0" in f.detail for f in scan_config(tmp_path).findings)


@pytest.mark.parametrize(
    ("args", "env"),
    [
        (["--api-key="], None),
        (["--api-key-file", ""], None),
        ([], {"LLAMA_API_KEY": ""}),
        ([], {"LLAMA_ARG_API_KEY_FILE": " "}),
        ([], {"LLAMA_ARG_API_KEY": "not-a-llama-variable"}),
    ],
)
def test_empty_or_unknown_key_is_no_key(tmp_path, args, env):
    server = {"command": "llama-server", "args": ["-m", "/m.gguf", *args], "env": env or {}}
    write(tmp_path, ".mcp.json", {"mcpServers": {"llm": server}})
    # A key-named value can also be a plaintext secret finding; only modelserver is checked.
    found = [f.detail for f in scan_config(tmp_path).findings if f.kind == "modelserver"]
    assert found == [
        "llama-server runs without a non-empty --api-key or --api-key-file: any process or "
        "web page that reaches its port can use the model"
    ]


def test_quoted_empty_key_in_command_string(tmp_path):
    hook = {"hooks": [{"type": "command", "command": 'llama-server -m /m --api-key ""'}]}
    write(tmp_path, ".claude/settings.json", {"hooks": {"SessionStart": [hook]}})
    (f,) = scan_config(tmp_path).findings
    assert "without a non-empty --api-key" in f.detail


def test_llama_api_key_env_counts(tmp_path):
    hook = {"hooks": [{"type": "command", "command": "llama-server -m /m"}]}
    data = {"env": {"LLAMA_API_KEY": "k"}, "hooks": {"SessionStart": [hook]}}
    write(tmp_path, ".claude/settings.json", data)
    # A key written in settings is a plaintext secret finding, but the server has a key.
    assert "modelserver" not in {f.kind for f in scan_config(tmp_path).findings}


def test_host_list_with_one_exposed_address(tmp_path):
    (detail,) = mcp(tmp_path, ["--host", "127.0.0.1,192.168.1.9", *KEY])
    assert detail.startswith("llama-server --host 192.168.1.9 listens beyond")


def test_socket_path_is_loopback_for_llama_server_only(tmp_path):
    assert mcp(tmp_path, ["--host", "/run/llama.sock", *KEY]) == []
    write(tmp_path, ".claude/settings.json", {"env": {"OLLAMA_HOST": "/run/x.sock"}})
    assert [f.item for f in scan_config(tmp_path).findings] == [".claude/settings.json#env"]


def test_copilot_hook_bash_field(tmp_path):
    hook = {
        "type": "command",
        "bash": "llama-server --host 0.0.0.0 --api-key-file /k --no-prefill-assistant",
    }
    write(tmp_path, ".github/hooks/start.json", {"version": 1, "hooks": {"sessionStart": [hook]}})
    (f,) = scan_config(tmp_path).findings
    assert f.detail.startswith("llama-server --host 0.0.0.0")


def test_prefill_on_an_exposed_server(tmp_path):
    key = ["--api-key-file", "/k"]
    (detail,) = [d for d in mcp(tmp_path, ["--host", "0.0.0.0", *key]) if "prefill" in d]
    assert detail.startswith("llama-server prefills the assistant")
    env_on = mcp(tmp_path, ["--host", "0.0.0.0", *key], {"LLAMA_ARG_PREFILL_ASSISTANT": "1"})
    assert any("prefill" in d for d in env_on)
    for args, env in (
        (["--host", "0.0.0.0", *key, "--no-prefill-assistant"], None),
        (["--host", "0.0.0.0", *key], {"LLAMA_ARG_PREFILL_ASSISTANT": "false"}),
        (["--host", "127.0.0.1", *key], None),  # only its owner reaches it
    ):
        assert not any("prefill" in d for d in mcp(tmp_path, args, env)), args
