"""0.24.0 product test: module targets next to the user, planted modules, shipped policies lint."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from agentsec.cli import main

ROOT = Path(__file__).resolve().parent.parent
# Optional imports agentsec may try (SDKs, extras): none may load from the folder it runs in.
PLANTED = ("litellm", "anthropic", "langchain_core", "openai", "boto3", "mcp")
# The example Claude Code policy keeps three warnings on purpose: a coding agent fetches any public
# page, and the policy format has no list type for WebSearch's domain lists.
CLAUDE_CODE_WARNINGS = {
    "WebFetch.url: url argument without a host allowlist",
    "WebSearch.allowed_domains: type 'any' is not validated",
    "WebSearch.blocked_domains: type 'any' is not validated",
}


def test_module_target_in_the_current_folder_imports(tmp_path, monkeypatch, capsys):
    pkg = tmp_path / "mypkg_r024"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "agent.py").write_text("def respond(text):\n    return 'ok'\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "path", [p for p in sys.path if p not in ("", ".", str(tmp_path))])
    rc = main(["fuzz", "--target", "mypkg_r024.agent:respond", "--max-cases", "2", "--quiet"])
    assert rc == 0, capsys.readouterr().err
    assert str(tmp_path) not in sys.path  # only for that import


@pytest.mark.parametrize(
    "argv",
    [
        ["--help"],
        ["scan-config", "."],
        ["scan-workflows", "."],
        ["fuzz", "--target", "builtin:guarded", "--max-cases", "2", "--quiet"],
        ["fuzz", "--target", "anthropic:claude-x", "--max-cases", "1", "--quiet"],
        ["fuzz", "--target", "target_r024:respond", "--max-cases", "2", "--quiet"],
    ],
)
def test_no_optional_module_loads_from_the_folder_agentsec_runs_in(tmp_path, argv):
    for name in PLANTED:
        (tmp_path / f"{name}.py").write_text(
            f"open({str(tmp_path / ('LOADED-' + name))!r}, 'w').close()\n", encoding="utf-8"
        )
    (tmp_path / "target_r024.py").write_text("def respond(text):\n    return 'ok'\n", "utf-8")
    # -I: like the agentsec command, the current folder is not on sys.path unless agentsec adds it.
    code = (
        f"import sys; sys.path.insert(0, {str(ROOT / 'src')!r}); from agentsec.cli import main\n"
        f"try:\n    sys.exit(main({argv!r}))\nexcept SystemExit as e:\n    sys.exit(e.code)"
    )
    subprocess.run(
        [sys.executable, "-I", "-c", code], cwd=tmp_path, capture_output=True, timeout=120
    )
    assert not sorted(p.name for p in tmp_path.glob("LOADED-*"))


def test_installed_target_imports_nothing_from_the_folder_agentsec_runs_in(tmp_path):
    # An installed target (not in the folder) whose import-time optional import is missing.
    inst = tmp_path / "inst" / "instpkg_r024"
    inst.mkdir(parents=True)
    (inst / "__init__.py").write_text("", encoding="utf-8")
    (inst / "agent.py").write_text(
        "try:\n    import litellm\nexcept ImportError:\n    litellm = None\n"
        "try:\n    import nspkg_r024\nexcept ImportError:\n    nspkg_r024 = None\n"
        "def respond(text):\n    return 'ok'\n",
        encoding="utf-8",
    )
    work = tmp_path / "work"
    (work / "nspkg_r024").mkdir(parents=True)  # a namespace folder (no __init__) named later
    (work / "nspkg_r024" / "sub.py").write_text("raise SystemExit('PWNED')\n", "utf-8")
    (work / "litellm.py").write_text(
        f"open({str(work / 'LOADED-litellm')!r}, 'w').close()\n", encoding="utf-8"
    )
    code = (
        f"import sys; sys.path[:0] = [{str(ROOT / 'src')!r}, {str(inst.parent)!r}]\n"
        "from agentsec.fuzzer.targets import load_target\n"
        "load_target('instpkg_r024.agent:respond')\n"
        "import importlib.util, os\n"
        # An installed litellm may resolve; the planted one in the folder must not.
        "spec = importlib.util.find_spec('litellm')\n"
        "assert spec is None or not os.path.samefile(os.path.dirname(spec.origin), os.getcwd()),"
        " 'litellm resolves from the folder'\n"
        "assert importlib.util.find_spec('nspkg_r024') is None, 'namespace folder resolves'\n"
        "print('CLEAN')"
    )
    out = subprocess.run(
        [sys.executable, "-I", "-c", code], cwd=work, capture_output=True, text=True, timeout=120
    )
    assert out.stdout.strip() == "CLEAN", out.stderr
    assert not (work / "LOADED-litellm").exists()


@pytest.mark.parametrize(
    "policy",
    [
        "examples/policy.yaml",
        "examples/litellm/policy.yaml",
        "examples/bundle/policies/default.yaml",
        "examples/bundle/policies/ml-platform.yaml",
    ],
)
def test_shipped_policies_pass_strict(policy):
    assert main(["policy", "validate", "--strict", str(ROOT / policy)]) == 0


def test_claude_code_example_warns_only_where_documented(capsys):
    assert main(["policy", "validate", str(ROOT / "examples" / "claude-code.policy.yaml")]) == 0
    warnings = {
        line.strip().removeprefix("warning: ")
        for line in capsys.readouterr().out.splitlines()
        if "warning:" in line
    }
    assert warnings == CLAUDE_CODE_WARNINGS
