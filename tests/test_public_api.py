"""The curated top-level API: every name resolves, and importing agentsec stays light."""

from __future__ import annotations

import os
import subprocess
import sys

import agentsec
from tests.conftest import child_pythonpath


def test_every_exported_name_resolves() -> None:
    for name in agentsec.__all__:
        assert getattr(agentsec, name) is not None, name
    assert set(agentsec.__all__) <= set(dir(agentsec))
    assert set(agentsec.__all__) == {"__version__", *agentsec._EXPORTS}


def test_unknown_name_is_an_attribute_error() -> None:
    try:
        agentsec.not_a_name  # noqa: B018
    except AttributeError as exc:
        assert "not_a_name" in str(exc)
    else:
        raise AssertionError("expected AttributeError")


def test_import_agentsec_loads_no_submodule() -> None:
    code = "import sys, agentsec; print(sorted(m for m in sys.modules if m.startswith('agentsec')))"
    env = {**os.environ, "PYTHONPATH": child_pythonpath()}  # this checkout, not an older install
    out = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=True, env=env
    )
    assert out.stdout.strip() == "['agentsec']"
