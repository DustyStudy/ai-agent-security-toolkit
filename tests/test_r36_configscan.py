"""Round 36: llama-server option parsing, agent tools, Ollama origin wildcards."""

from __future__ import annotations

import pytest

from agentsec.configscan import _any_origin, _llama_findings, scan_config
from tests.test_configscan import write
from tests.test_configscan_modelserver import KEY, mcp
from tests.timing import cpu_budget


def test_valued_option_swallows_a_flag_like_word(tmp_path):
    # f3: llama.cpp names the model "--api-key", so the server binds 0.0.0.0 with no key.
    found = mcp(tmp_path, ["--alias", "--api-key", "--host", "0.0.0.0"])
    assert any(d.startswith("llama-server --host 0.0.0.0 listens") for d in found)
    assert any("without a non-empty --api-key" in d for d in found)


def test_unknown_option_before_a_flag_is_ambiguous(tmp_path):
    found = mcp(tmp_path, ["--future-opt", "--host", "0.0.0.0", *KEY])
    assert any("--future-opt is not an option agentsec knows" in d for d in found)
    assert any(d.startswith("llama-server --host 0.0.0.0 listens") for d in found)


def test_unknown_option_that_changes_nothing_is_not_reported(tmp_path):
    assert mcp(tmp_path, ["--future-opt", "x", "-m", "/m.gguf", *KEY]) == []


def test_known_valued_options_keep_the_line_clean(tmp_path):
    args = ["-a", "my-model", "-c", "4096", "--control-vector-layer-range", "1", "2", "-m"]
    assert mcp(tmp_path, [*args, "/m.gguf", "--jinja", *KEY]) == []


def test_underscore_option_names_are_read_as_dashes(tmp_path):
    # f2: llama.cpp replaces "_" with "-" in "--" options.
    found = mcp(tmp_path, ["--hf_repo", "a/b", "--log_verbose", "--api_key_file", "/k"])
    assert [d.split(" ")[1] for d in found] == ["--hf-repo", "--log-verbose"]


@pytest.mark.parametrize(
    "extra",
    [
        ["-hfd", "a/d"],
        ["--spec-draft-hf", "a/d"],
        ["--hf-repo-v", "a/v"],
        ["-mmu", "https://x.example/p.gguf"],
        ["--gpt-oss-20b-default"],
    ],
)
def test_more_runtime_downloads(tmp_path, extra):
    # f4
    (detail,) = mcp(tmp_path, [*extra, *KEY])
    assert detail.startswith(f"llama-server {extra[0]} downloads a model at start")


def test_download_env_forms(tmp_path):
    (detail,) = mcp(tmp_path, ["-m", "/m.gguf", *KEY], {"LLAMA_ARG_MMPROJ_URL": "https://x"})
    assert "LLAMA_ARG_MMPROJ_URL downloads" in detail


@pytest.mark.parametrize(
    ("args", "env"),
    [
        (["--tools", "all"], None),
        (["-ag"], None),
        (["--webui-mcp-proxy"], None),
        ([], {"LLAMA_ARG_TOOLS": "exec_shell_command"}),
        ([], {"LLAMA_ARG_AGENT": "true"}),
        ([], {"LLAMA_ARG_UI_MCP_PROXY": "1"}),
    ],
)
def test_agent_tools_and_mcp_proxy(tmp_path, args, env):
    # f5
    (detail,) = mcp(tmp_path, [*args, "-m", "/m.gguf", *KEY], env)
    assert "server-side agent tools" in detail


def test_agent_env_turned_off_is_clean(tmp_path):
    assert mcp(tmp_path, ["-m", "/m.gguf", *KEY], {"LLAMA_ARG_AGENT": "false"}) == []
    assert mcp(tmp_path, ["-m", "/m.gguf", "--no-agent", *KEY]) == []


@pytest.mark.parametrize(
    "value",
    [
        *("http://*,https://*", "https://*:8080", '"*"', "*://*", "http*", "'http://*.*'"),
        *("http://localhost*", "http://127.0.0.1*", "https://*.com", "https://*.github.io"),
        *("HTTP://*", "*.com", "*example.com", "*:8080"),
    ],
)
def test_ollama_origin_wildcards(tmp_path, value):
    # f6
    write(tmp_path, ".claude/settings.json", {"env": {"OLLAMA_ORIGINS": value}})
    (f,) = scan_config(tmp_path).findings
    assert f.kind == "modelserver" and "matches web origins anyone can set up" in f.detail


@pytest.mark.parametrize(
    "value",
    [
        *("http://*.example.com", "chrome-extension://*", "*://localhost", "http://a.b"),
        *("app://*", "moz-extension://*", "file://*", "http://localhost:*", "*.example.com"),
        *("https://*.example.com:8080", "http://*.localhost"),
    ],
)
def test_ollama_origin_narrow_patterns_are_clean(tmp_path, value):
    write(tmp_path, ".claude/settings.json", {"env": {"OLLAMA_ORIGINS": value}})
    assert scan_config(tmp_path).findings == []


def test_ollama_host_quotes_are_trimmed(tmp_path):
    write(tmp_path, ".claude/settings.json", {"env": {"OLLAMA_HOST": '"127.0.0.1:11434"'}})
    assert scan_config(tmp_path).findings == []


def test_long_argument_lists_stay_fast():
    args = ["--unknown_x", "--host", "0.0.0.0", "--alias", "a"] * 40000
    with cpu_budget(1.0, "llama-server args"):
        found = list(_llama_findings(args, None, {}))
    assert any("is not an option agentsec knows" in d for d in found)
    with cpu_budget(0.5, "OLLAMA_ORIGINS"):
        assert not _any_origin("http://*" + ".a" * 100000)


@pytest.mark.parametrize("switch", ["-fa", "--flash-attn", "--log-colors", "-rea"])
def test_switch_options_read_bare_as_older_builds_do(tmp_path, switch):
    # A bare -fa does not swallow the next option, nor the key file.
    found = mcp(tmp_path, ["-m", "/m.gguf", switch, "--host", "0.0.0.0", *KEY])
    assert [d.split(" ")[1] for d in found] == ["--host"]
    assert mcp(tmp_path, ["-m", "/m.gguf", "--host", "127.0.0.1", switch, *KEY]) == []
    assert mcp(tmp_path, ["-m", "/m.gguf", switch, "on", *KEY]) == []
