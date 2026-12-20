"""Stage 3 (G-H1): the ``agentsec`` console script starts in ``_agentsec_entry``, outside the
package, so a hook whose ``agentsec/__init__.py`` fails still exits 2 (block), not 1."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
import yaml

from tests.conftest import child_pythonpath
from tests.test_claude_code_hook import example_policy, pre

ROOT = Path(__file__).resolve().parents[1]
RUN = "import _agentsec_entry, sys; sys.argv = ['agentsec', *sys.argv[1:]]; sys.exit(_agentsec_entry.main())"
BROKEN_INIT = {
    "ImportError": "raise ImportError('cannot import name x from agentsec._broken')\n",
    "RuntimeError": "raise RuntimeError('broken install')\n",
    "KeyboardInterrupt": "raise KeyboardInterrupt\n",
    "SystemExit": "raise SystemExit(1)\n",
}
BAD = json.dumps(pre("DeleteEverything", path="/"))  # not in the policy: denied
GOOD = json.dumps(pre("Bash", command="pytest -q"))


def _run(*argv: str, broken: str = "", overlay: Path | None = None, stdin: str = GOOD):
    path = child_pythonpath()
    if broken:
        assert overlay is not None
        (overlay / "agentsec").mkdir(exist_ok=True)
        (overlay / "agentsec" / "__init__.py").write_text(BROKEN_INIT[broken], encoding="utf-8")
        path = os.pathsep.join((str(overlay), path))  # the broken agentsec wins over src
    env = dict(os.environ, PYTHONPATH=path)
    env.pop("AGENTSEC_PROFILE", None)
    return subprocess.run(
        [sys.executable, "-c", RUN, *argv],
        input=stdin,
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
    )


@pytest.fixture
def hook_args(tmp_path):
    workspace = tmp_path / "project"
    workspace.mkdir()
    policy = tmp_path / "policy.yaml"
    policy.write_text(yaml.safe_dump(example_policy(workspace)), encoding="utf-8")
    return ["hook", "--policy", str(policy), "--state-dir", str(tmp_path / "state")]


@pytest.mark.parametrize("broken", list(BROKEN_INIT))
def test_hook_blocks_when_the_package_init_fails(hook_args, tmp_path, broken):
    done = _run(*hook_args, broken=broken, overlay=tmp_path)
    assert done.returncode == 2, done.stderr
    assert done.stderr.startswith("agentsec hook: blocked, "), done.stderr
    assert "Traceback" not in done.stderr


@pytest.mark.parametrize("broken", ["ImportError", "RuntimeError"])
def test_hook_remote_blocks_when_the_package_init_fails(tmp_path, broken):
    done = _run("hook-remote", "--pdp-url", "http://127.0.0.1:9", broken=broken, overlay=tmp_path)
    assert done.returncode == 2, done.stderr
    assert done.stderr.startswith("agentsec hook-remote: blocked, "), done.stderr


def test_other_commands_keep_the_traceback_and_exit_1(tmp_path):
    done = _run("policy", "--help", broken="RuntimeError", overlay=tmp_path)
    assert done.returncode == 1
    assert "Traceback" in done.stderr and "RuntimeError: broken install" in done.stderr


def test_hook_through_the_shim_still_allows_and_blocks(hook_args):
    allowed = _run(*hook_args, stdin=GOOD)
    # Allow is exit 0 with nothing written: no block line, no traceback, no decision JSON.
    assert (allowed.returncode, allowed.stdout, allowed.stderr) == (0, "", ""), allowed.stderr
    denied = _run(*hook_args, stdin=BAD)
    assert denied.returncode == 2 and denied.stdout == "" and denied.stderr, denied.stderr


def test_other_commands_through_the_shim_are_unchanged():
    assert _run("policy", "--help").returncode == 0
    assert _run("no-such-command").returncode == 2  # argparse's usage error, as before


def test_console_script_points_at_the_shim():
    meta = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert meta["project"]["scripts"]["agentsec"] == "_agentsec_entry:main"
    assert "_agentsec_entry" in meta["tool"]["setuptools"]["py-modules"]
