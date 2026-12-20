"""Each Helm chart renders with its ci/scan-values.yaml, so the CI scanners do not skip it.

The charts must still refuse default values (tests/test_l1_helm.py and the ci.yml helm job).
Needs the helm binary; skipped without it.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

CHARTS = sorted((Path(__file__).resolve().parent.parent / "deploy" / "helm").iterdir())
HELM = shutil.which("helm")


def test_every_chart_has_scan_values():
    assert CHARTS
    for chart in CHARTS:
        assert (chart / "ci" / "scan-values.yaml").is_file(), chart.name


@pytest.mark.skipif(HELM is None, reason="helm is not installed")
@pytest.mark.parametrize("chart", CHARTS, ids=lambda c: c.name)
def test_chart_renders_with_scan_values(chart):
    values = chart / "ci" / "scan-values.yaml"
    run = subprocess.run(
        [HELM, "template", "t", str(chart), "-f", str(values)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert run.returncode == 0, run.stderr
    assert "kind: StatefulSet" in run.stdout


@pytest.mark.skipif(HELM is None, reason="helm is not installed")
@pytest.mark.parametrize("chart", CHARTS, ids=lambda c: c.name)
def test_chart_still_refuses_default_values(chart):
    run = subprocess.run(
        [HELM, "template", "t", str(chart)], capture_output=True, text=True, timeout=60
    )
    assert run.returncode != 0
