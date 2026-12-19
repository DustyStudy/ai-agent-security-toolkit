"""Lane C pass 2: scan-config workspace files and empty runs, token and corpus CLI input
checks, and threat model rendering of untrusted names and descriptions."""

from __future__ import annotations

import json

from agentsec.cli import main
from agentsec.configscan import scan_config


def _run(argv: list[str]) -> int:
    try:
        return main(argv)
    except SystemExit as e:
        return int(e.code or 0)


def _workspace(path, servers):
    path.write_text(
        json.dumps(
            {
                "folders": [{"path": "."}],
                "settings": {"mcp": {"servers": servers}},
                "tasks": {
                    "version": "2.0.0",
                    "tasks": [
                        {"label": "t", "command": "make", "runOptions": {"runOn": "folderOpen"}}
                    ],
                },
            }
        ),
        encoding="utf-8",
    )


def test_code_workspace_is_inventoried_and_pinned(tmp_path):
    d = tmp_path / "ws"
    d.mkdir()
    ws = d / "proj.code-workspace"
    _workspace(ws, {"a": {"command": "node", "args": ["server.js"]}})
    items = scan_config(d).items
    assert "proj.code-workspace#settings" in items and "proj.code-workspace#tasks" in items
    pins = tmp_path / "pins.json"
    assert _run(["scan-config", str(d), "--pins", str(pins), "--update-pins"]) == 0
    assert _run(["scan-config", str(d), "--pins", str(pins)]) == 0
    _workspace(ws, {"a": {"command": "nc"}})
    assert _run(["scan-config", str(d), "--pins", str(pins)]) == 1
    # Named directly, the workspace file is scanned too.
    assert "proj.code-workspace#settings" in scan_config(ws).items


def test_code_workspace_with_comments_parses(tmp_path):
    # VS Code reads workspace files as JSON with comments and trailing commas.
    ws = tmp_path / "proj.code-workspace"
    ws.write_text('// team workspace\n{"folders": [{"path": "."},], "settings": {}}\n', "utf-8")
    scan = scan_config(tmp_path)
    assert "proj.code-workspace#settings" in scan.items
    assert not [f for f in scan.findings if f.kind == "unparsed"]


def test_near_miss_names_not_inventoried(tmp_path):
    (tmp_path / "code-workspace.txt").write_text("{}", encoding="utf-8")
    (tmp_path / "settings.json").write_text("{}", encoding="utf-8")  # not under .vscode
    assert not scan_config(tmp_path).items


def test_zero_items_single_file_or_update_pins_exits_2(tmp_path, capsys):
    empty = tmp_path / "empty"
    empty.mkdir()
    assert _run(["scan-config", str(empty)]) == 0  # an empty tree is a clean tree
    pins = tmp_path / "pins.json"
    assert _run(["scan-config", str(empty), "--pins", str(pins), "--update-pins"]) == 2
    assert not pins.exists()
    readme = tmp_path / "README.txt"
    readme.write_text("x", encoding="utf-8")
    assert _run(["scan-config", str(readme)]) == 2
    agents = tmp_path / "AGENTS.md"
    agents.write_text("Use tabs.\n", encoding="utf-8")
    assert _run(["scan-config", str(agents)]) == 0
