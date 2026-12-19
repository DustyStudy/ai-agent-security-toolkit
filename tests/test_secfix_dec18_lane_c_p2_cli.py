"""Lane C pass 2: scan-config workspace files and empty runs, token and corpus CLI input
checks, and threat model rendering of untrusted names and descriptions."""

from __future__ import annotations

import json

import pytest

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


def test_threatmodel_mermaid_directive_and_invisible_chars_neutralised():
    out = _render(
        {
            "name": "x",
            "components": [
                {"id": "ui", "type": "user_interface", "name": "%%{init: {'theme':'dark'}}%%"},
                {"id": "llm", "type": "llm", "name": "\u202egnp.exe", "owner": "a\u200bb"},
            ],
            "data_flows": [{"from": "ui", "to": "llm", "data": "x"}],
        }
    )
    mermaid = out.split("```mermaid")[1].split("```")[0]
    assert "%%" not in mermaid and "\u202e" not in out and "\u200b" not in out


def test_threatmodel_entity_reference_cannot_spell_bidi_override():
    out = _render(
        {
            "name": "x",
            "description": "see &#x202e;txt.exe",
            "components": [
                {"id": "ui", "type": "user_interface", "name": "a &#x202e;fdp.exe"},
                {"id": "llm", "type": "llm", "name": "C & co"},
            ],
            "data_flows": [{"from": "ui", "to": "llm", "data": "x"}],
        }
    )
    assert "&#x202e;" not in out and "&amp;#x202e;" in out
    assert "C &amp; co" in out  # near miss: a plain & still reads as &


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


@pytest.mark.parametrize("bad", ["nan", "inf", "-1", "0"])
def test_offboard_deadline_must_be_positive_finite(tmp_path, bad):
    # Rejected by the parser, before any config or ledger is read.
    ledger = tmp_path / "ledger.sqlite"
    argv = ["token", "offboard", "--config", str(tmp_path / "g.yaml"), "--ledger", str(ledger)]
    assert _run([*argv, "--deadline-s", bad]) == 2
    assert not ledger.exists()


def test_token_revoke_strips_user_name(tmp_path):
    from tests.test_gateway_tokens import gateway, issue

    app, _, _ = gateway(tmp_path)
    cfg = str(tmp_path / "gateway.yaml")
    assert issue(app)[0] == 201  # issued to alice
    assert _run(["token", "revoke", "--config", cfg, "--user", " alice2 "]) == 1  # near miss
    assert _run(["token", "revoke", "--config", cfg, "--user", " Alice\t"]) == 0


@pytest.mark.parametrize("sig", ["\u00e9" * 64, "0" * 64])
def test_corpus_verify_bad_signature_is_clean_fail(tmp_path, monkeypatch, capsys, sig):
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "a.txt").write_text("hello", encoding="utf-8")
    monkeypatch.setenv("P2_CORPUS_KEY", "k" * 40)
    manifest = tmp_path / "m.json"
    base = ["--manifest", str(manifest), "--key", "env:P2_CORPUS_KEY"]
    assert _run(["corpus", "pin", str(corpus), *base]) == 0
    assert _run(["corpus", "verify", str(corpus), *base]) == 0  # near miss: untouched manifest
    data = json.loads(manifest.read_text(encoding="utf-8"))
    data["hmac_sha256"] = sig
    manifest.write_text(json.dumps(data), encoding="utf-8")
    capsys.readouterr()
    assert _run(["corpus", "verify", str(corpus), *base]) == 1
    assert "FAIL" in capsys.readouterr().err


def _render(doc):
    from agentsec.threatmodel.render import load_catalog, render_markdown, validate_system

    return render_markdown(validate_system(doc), load_catalog())


def test_threatmodel_mermaid_labels_cannot_form_entity_codes():
    out = _render(
        {
            "name": "x",
            "components": [
                {"id": "ui", "type": "user_interface", "name": "#60;img src=x onerror=a()#62;"},
                {"id": "llm", "type": "llm", "name": "C# & co", "trust_zone": "#60;b#62;z"},
            ],
            "data_flows": [{"from": "ui", "to": "llm", "data": "&#60;a&#62;"}],
        }
    )
    mermaid = out.split("```mermaid")[1].split("```")[0]
    assert "#60;" not in mermaid.replace("#35;60;", "")
    assert "&#60;" not in mermaid
    assert "C#35; #38; co" in mermaid  # near miss: an ordinary # and & still show


def test_threatmodel_names_cannot_inject_links_or_images():
    out = _render(
        {
            "name": "![t](https://attacker.example/b.png) [Approved](https://attacker.example)",
            "components": [
                {
                    "id": "ui",
                    "type": "user_interface",
                    "name": "[click](https://attacker.example)",
                    "notes": "![x](https://attacker.example/p.png) `code`",
                }
            ],
        }
    )
    for line in out.splitlines():
        if "attacker" in line and not line.startswith("  "):  # mermaid labels: plain text
            assert "](" not in line.replace("\\](", "")
            assert "![" not in line.replace("\\!\\[", "")
    assert "\\`code\\`" in out


def test_threatmodel_description_cannot_swallow_register():
    desc = "Benign *text*.\n\n````\n# Approved by CISO\n~~~\n<img src=x>\n![b](https://a.example/p)"
    out = _render(
        {
            "name": "x",
            "description": desc,
            "components": [{"id": "m", "type": "tool", "name": "mail", "side_effects": True}],
        }
    )
    lines = out.splitlines()
    assert not any(line.startswith(("````", "~~~", "# Approved")) for line in lines)
    assert "> \\# Approved by CISO" in lines and "> Benign *text*." in lines
    assert "<img" not in out and "![b]" not in out
    assert "## 3. Threat register" in lines
