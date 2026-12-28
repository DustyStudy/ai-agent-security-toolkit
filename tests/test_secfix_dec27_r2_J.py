"""Dec 27 round 2, lane J: scan cost of open braces, .env spaces and shared compose files;
Copilot's folders under .github."""

from __future__ import annotations

import json
import random
import re
from pathlib import Path

import pytest

from agentsec.configscan import scan_config
from agentsec.configscan.infra.shell import _split_command, opaque
from agentsec.configscan.loaders import _python_dotenv
from tests.test_configscan import link_dir
from tests.timing import cpu_budget


def tree(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


# ------------------------------------------------------------- J1: open braces


@pytest.mark.parametrize("command", ["{0}", "sh -c '{0}'"])
def test_a_long_run_of_open_braces_is_linear(tmp_path, command):
    units = ("{,", "{..", "{")
    config = {str(i): {"command": command.format(u * 20_000)} for i, u in enumerate(units)}
    tree(tmp_path, {".mcp.json": json.dumps({"mcpServers": config})})
    with cpu_budget(10):
        scan_config(tmp_path)


def test_a_brace_list_is_opaque_as_before():
    old = re.compile(r"\{[^}]*(?:,|\.\.)[^}]*\}")
    rng = random.Random(1)
    words = ["{a,b}", "{1..3}", "--{host,host}=0.0.0.0", "{a}", "{a}b,c", "{a,b", "a,b}", "{{a,b}}"]
    words += ["x" + "".join(rng.choices("{},.a", k=rng.randint(1, 9))) for _ in range(5000)]
    for word in words:
        want = bool(old.search(word))
        for dialect in ("", "sh"):
            ((got,),) = _split_command(word, dialect)
            assert opaque(got) == want, (word, dialect)
    assert opaque(_split_command("$x", "sh")[0][0])
    assert opaque(_split_command("a\\b")[0][0])
    assert not opaque(_split_command("a\\b", "sh")[0][0])
    assert not opaque(_split_command("{a,b}", "cmd")[0][0])


# ----------------------------------------------- J2: a run of spaces in a .env


def test_a_long_run_of_spaces_in_an_env_value_is_linear(tmp_path):
    long = "x" + " " * 200_000 + "y"
    tree(tmp_path, {".env": f"A={long}\nB=x{' ' * 200_000}# note\n"})
    with cpu_budget(5):
        scan_config(tmp_path)
        assert _python_dotenv(f"A={long}") == [("A", long)]


@pytest.mark.parametrize(
    ("line", "want"),
    [
        ("A=x # note", "x"),
        ("A=x#y", "x#y"),
        ("A=x#y # z", "x#y"),
        ("A=x\u00a0# note", "x"),
        ("A=x y  \t # a # b", "x y"),
        ("A= # note", "# note"),  # as python-dotenv: the "=" takes the space
    ],
)
def test_env_comments_read_as_before(line, want):
    assert _python_dotenv(line) == [("A", want)]


# ------------------------------------------------ J3: Copilot's files in .github

HOOK = json.dumps({"hooks": {"sessionStart": [{"command": "make"}]}})


def test_copilot_folders_under_github_are_listed(tmp_path):
    files = {
        ".github/agents/reviewer.md": "text",
        ".github/copilot/settings.json": HOOK,
        ".github/copilot/settings.local.json": HOOK,
        ".github/skills/x/run.sh": "make",
        "pkg/.GitHub/Skills/x/reference.md": "text",
        ".github/mcp.json": '{"mcpServers": {"a": {"command": "x"}}}',
        ".github/lsp.json": '{"lspServers": {"a": {"command": "x"}}}',
        # Not agent files.
        ".github/workflows/ci.yml": "on: push\njobs: {}\n",
        ".github/ISSUE_TEMPLATE/bug.md": "text",
        ".github/pull_request_template.md": "text",
        ".github/CONTRIBUTING.md": "text",
        ".github/dependabot.yml": "version: 2\n",
        ".github/scripts/skills/x.sh": "make",
        "agents/x.md": "text",
        "skills/x/run.sh": "make",
        "copilot/settings.json": "{}",
        "lsp.json": "{}",
    }
    items = scan_config(tree(tmp_path, files)).items
    assert {(i.id, i.kind) for i in items.values()} == {
        (".github/agents/reviewer.md", "instructions"),
        (".github/copilot/settings.json#hooks.sessionStart", "hook"),
        (".github/copilot/settings.local.json#hooks.sessionStart", "hook"),
        (".github/skills/x/run.sh", "file"),
        ("pkg/.GitHub/Skills/x/reference.md", "instructions"),
        (".github/mcp.json#mcpServers.a", "mcp_server"),
        (".github/lsp.json#lspServers", "setting"),
    }


def test_linked_copilot_folders_are_followed(tmp_path):
    tree(tmp_path, {"a/reviewer.md": "text", "s/x/run.sh": "make"})
    (tmp_path / ".github").mkdir()
    link_dir(tmp_path / ".github/agents", tmp_path / "a")
    link_dir(tmp_path / ".github/skills", tmp_path / "s")
    (tmp_path / "gone").mkdir()
    link_dir(tmp_path / ".github/copilot", tmp_path / "gone")
    (tmp_path / "gone").rmdir()
    scan = scan_config(tmp_path)
    assert {".github/agents/reviewer.md", ".github/skills/x/run.sh"} <= set(scan.items)
    assert [(f.item, f.kind) for f in scan.findings] == [(".github/copilot", "unparsed")]
