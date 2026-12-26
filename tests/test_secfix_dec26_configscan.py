"""scan-config security fix, Dec 26 (E-1): a cap on the entries one config file may hold."""

from __future__ import annotations

import pytest

from agentsec.cli import main
from agentsec.configscan import scan_config
from tests.test_configscan import kinds, write

MANY = range(1001)


@pytest.mark.parametrize(
    ("rel", "content"),
    [
        (".mcp.json", {f"k{i}": "v" for i in MANY}),
        (".mcp.json", {"mcpServers": {f"s{i}": {} for i in MANY}}),
        (".claude/settings.json", {"hooks": {f"h{i}": [] for i in MANY}}),
        (".env", "".join(f"K{i}=v\n" for i in MANY)),
    ],
    ids=["top-level", "servers", "hooks", "env"],
)
def test_a_file_with_too_many_entries_fails_closed(tmp_path, rel, content):
    write(tmp_path / "repo", rel, content)
    scan = scan_config(tmp_path / "repo")
    assert (kinds(scan.findings), scan.items) == ({(rel, "oversized")}, {})
    pins = tmp_path / "pins.json"
    args = ["scan-config", str(tmp_path / "repo"), "--pins", str(pins), "--update-pins"]
    assert main(args) == 1
    assert not pins.exists()


def test_a_few_hundred_servers_and_hooks_still_scan(tmp_path):
    servers = {f"s{i}": {"command": "npx", "args": [f"mcp-{i}"]} for i in range(300)}
    hooks = {f"h{i}": [] for i in range(300)}
    write(tmp_path, ".mcp.json", {"mcpServers": servers, "hooks": hooks})
    scan = scan_config(tmp_path)
    assert (scan.findings, len(scan.items)) == ([], 600)
