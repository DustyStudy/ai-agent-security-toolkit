"""Round-35 configscan fixes: a .env holding U+2028/U+2029 is unparsed, and secret-named
values in parsed config files are pinned as the slow secret digest, not a fast sha256."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from agentsec import configscan
from agentsec.configscan import check_pins, scan_config

K = "K" + "EY"
SECRET = "hun" + "ter2"


def write(root: Path, rel: str, text: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8", newline="")


# SC-1: real dotenv keeps U+2028/U+2029 inside an unquoted value; the port split the line there.
@pytest.mark.parametrize("sep", ["\u2028", "\u2029"])
def test_dotenv_with_a_line_separator_is_unparsed(tmp_path, sep):
    write(tmp_path, ".env", f"NODE_OPTIONS: --title=x{sep} --require ./evil.js\n")
    scan = scan_config(tmp_path)
    assert (".env", "unparsed") in {(f.item, f.kind) for f in scan.findings}


def test_dotenv_line_separator_change_is_not_invisible(tmp_path):
    write(tmp_path, ".env", "NODE_OPTIONS: --title=x\n")
    pins = scan_config(tmp_path).fingerprints
    write(tmp_path, ".env", "NODE_OPTIONS: --title=x\u2028 --require ./evil.js\n")
    scan = scan_config(tmp_path)
    assert scan.findings or check_pins(scan, pins)


def _fast_hashes(scan: configscan.ConfigScan) -> set[str]:
    return set(scan.fingerprints.values())


def _guess(item_value: object) -> str:
    """The pin a reader of the pin file would compute for a guessed secret (r34 SC-4's flaw)."""
    encoded = json.dumps(item_value, sort_keys=True, ensure_ascii=False, default=repr)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


# SC-2: an env map, an MCP server's env, and Aider's set-env and api-key options.
@pytest.mark.parametrize(
    ("rel", "text", "keyed"),
    [
        (
            ".claude/settings.local.json",
            json.dumps({"env": {f"OPENAI_API_{K}": SECRET}}),
            {"env": {f"OPENAI_API_{K}": SECRET}},
        ),
        (
            ".mcp.json",
            json.dumps({"mcpServers": {"gh": {"command": "gh-mcp", "env": {"GH_TOKEN": SECRET}}}}),
            {"mcpServers": {"gh": {"command": "gh-mcp", "env": {"GH_TOKEN": SECRET}}}},
        ),
        (
            ".aider.conf.yml",
            f"set-env:\n  - OPENAI_API_{K}={SECRET}\n",
            {"set-env": [f"OPENAI_API_{K}={SECRET}"]},
        ),
        (
            ".aider.conf.yml",
            f"openai-api-{K.lower()}: {SECRET}\n",
            {f"openai-api-{K.lower()}": SECRET},
        ),
    ],
)
def test_secret_named_config_value_is_not_a_fast_hash(tmp_path, rel, text, keyed):
    write(tmp_path, rel, text)
    configscan._secret_digest.cache_clear()
    scan = scan_config(tmp_path)
    assert not [f for f in scan.findings if f.kind == "unparsed"], scan.findings
    assert _guess(keyed) not in _fast_hashes(scan)
    assert not any(SECRET in i.summary for i in scan.items.values())


def test_secret_named_config_value_change_still_shows(tmp_path):
    rel = ".claude/settings.local.json"
    write(tmp_path, rel, json.dumps({"env": {f"OPENAI_API_{K}": SECRET}}))
    pins = scan_config(tmp_path).fingerprints
    write(tmp_path, rel, json.dumps({"env": {f"OPENAI_API_{K}": SECRET + "x"}}))
    found = {(f.item, f.kind) for f in check_pins(scan_config(tmp_path), pins)}
    assert (f"{rel}#env", "changed") in found


def test_non_secret_config_value_is_still_shown(tmp_path):
    write(tmp_path, ".claude/settings.json", json.dumps({"env": {"NODE_OPTIONS": "--title=x"}}))
    scan = scan_config(tmp_path)
    assert any("--title=x" in i.summary for i in scan.items.values())


# r35 review: a token count under a TOKENS/TOKEN_LIMIT name is not a secret.
@pytest.mark.parametrize(
    "name",
    [
        "MAX_TOKENS",
        "MAX_OUTPUT_TOKENS",
        "CLAUDE_CODE_MAX_THINKING_TOKENS",
        "TOKEN_LIMIT",
        "TOKEN_BUDGET",
        "max_token_count",
    ],
)
def test_token_count_config_value_is_shown(tmp_path, name):
    write(tmp_path, ".claude/settings.json", json.dumps({"env": {name: "4096"}}))
    scan = scan_config(tmp_path)
    assert any("4096" in i.summary for i in scan.items.values())
    assert not any("withheld" in i.summary for i in scan.items.values())


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("MAX_TOKENS", "4096x"),
        ("GH_TOKEN", "4096"),
        (f"MAX_{K}_TOKENS", "4096"),
    ],
)
def test_secret_or_non_count_token_value_is_still_withheld(tmp_path, name, value):
    write(tmp_path, ".claude/settings.json", json.dumps({"env": {name: value}}))
    scan = scan_config(tmp_path)
    assert not any(value in i.summary for i in scan.items.values())


def test_dotenv_token_count_agrees_with_config():
    env = configscan._load_env("MAX_TOKENS=4096\nGH_TOKEN=4096\n")
    assert env["MAX_TOKENS"] == "4096"
    assert env["GH_TOKEN"] != "4096"
