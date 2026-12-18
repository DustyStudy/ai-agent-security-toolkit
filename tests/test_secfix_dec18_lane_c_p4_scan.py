"""Dec 18 lane C pass 4: shell words the model-server parser read wrongly; YAML 1.1 line breaks."""

from __future__ import annotations

from pathlib import Path

import pytest

from agentsec.workflowscan import scan_workflows

HEAD = "on: issue_comment\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n"
STEP = "      - name: x{sep}        if: github.actor == 'me'\n        run: npx claude -p hi\n"


def _workflow(tmp_path: Path, text: str) -> list[tuple[str, str]]:
    folder = tmp_path / ".github" / "workflows"
    folder.mkdir(parents=True)
    (folder / "t.yml").write_text(text, encoding="utf-8", newline="")
    return [(f.kind, f.detail) for f in scan_workflows(tmp_path)]


@pytest.mark.parametrize("sep", ["\x85", "\u2028", "\u2029"])
def test_workflow_with_a_yaml11_line_break_is_not_checked(tmp_path, sep):
    found = _workflow(tmp_path, HEAD + STEP.format(sep=sep))
    assert [k for k, _ in found] == ["unparsed"]


def test_workflow_without_them_is_read_as_before(tmp_path):
    assert _workflow(tmp_path, HEAD + STEP.format(sep="\n")) == []
    found = _workflow(tmp_path / "b", HEAD + "      - run: npx claude -p hi\n")
    assert [k for k, _ in found] == ["agent_untrusted_input"]
