"""0.24.0 product test: module targets next to the user, python -m agentsec, shipped policies lint."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from agentsec.cli import main

ROOT = Path(__file__).resolve().parent.parent
# The example Claude Code policy keeps three warnings on purpose: a coding agent
# fetches any public page, and the policy format has no list type for WebSearch's domain lists.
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
    assert sys.path[-1] == str(tmp_path)  # appended: an installed module still wins


def test_python_dash_m_agentsec_runs_the_cli():
    out = subprocess.run(
        [sys.executable, "-m", "agentsec", "--version"],
        capture_output=True,
        text=True,
        timeout=60,
        env={"PYTHONPATH": str(ROOT / "src"), "SYSTEMROOT": os.environ.get("SYSTEMROOT", "")},
        check=False,
    )
    assert out.returncode == 0, out.stderr
    assert out.stdout.startswith("agentsec ")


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
