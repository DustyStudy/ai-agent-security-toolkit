"""Lane C pass 4: sandbox runner fixes."""

from __future__ import annotations

import json
import os
import sys

import pytest

from agentsec.sandbox.subprocess_runner import CommandDenied, ExecRule, SafeCommandRunner

PY = os.path.realpath(sys.executable)

_FAKE_ENDS = [" --", "\t--", "\u2013\u2013", "\u2014-"] + (
    ["/-"] if sys.platform == "win32" else []
)


def _runner(tmp_path, **rule_kw):
    return SafeCommandRunner(
        {"py": ExecRule(executable=PY, **rule_kw)},
        cwd_roots=[str(tmp_path)],
        inherit_env=["SystemRoot"],
    )


@pytest.mark.parametrize("sep", _FAKE_ENDS)
def test_lookalike_double_dash_does_not_end_the_option_check(tmp_path, sep):
    # The program gets the raw spelling as a positional and keeps parsing options after it.
    script = tmp_path / "s.py"
    script.write_text("pass\n")
    r = _runner(tmp_path, allowed_options=["--"])
    with pytest.raises(CommandDenied, match="allowed_options"):
        r.run("py", [str(script), sep, "-o", "x"])


def test_real_double_dash_still_ends_the_option_check(tmp_path):
    script = tmp_path / "s.py"
    script.write_text("import json, sys; print(json.dumps(sys.argv[1:]))\n")
    r = _runner(tmp_path, allowed_options=["--"])
    out = r.run("py", [str(script), "--", "-odd-file-name"])
    assert json.loads(out.stdout) == ["--", "-odd-file-name"]
