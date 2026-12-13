"""Round 29 sandbox fix: Windows best-fit look-alikes in arguments are refused.

A program with an ANSI main() (every MinGW/msvcrt tool, such as Git for Windows'
mingw64\\bin\\curl.exe) gets its command line converted to the ANSI code page with best-fit
mapping. U+FF0D/U+2010/U+2011/U+2212 become '-', U+FF02 '"', U+3000 ' ', U+FF20 '@', so
"\\uff0d\\uff0doutput" passed allowed_options and deny_args as a positional argument and curl
received "--output". A rule that checks its arguments now refuses any argument the ANSI code
page cannot hold exactly.
"""

import os
import sys

import pytest

from agentsec.sandbox import CommandDenied, ExecRule, SafeCommandRunner

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows command-line conversion")


def _runner(root, **rule):
    return SafeCommandRunner(
        {"cc": ExecRule(executable=sys.executable, **rule)}, cwd_roots=[str(root)]
    )


CHECKING_RULES = [
    {"allowed_options": ["-s", "--fail", "--"]},
    {"deny_args": ["-o", "--output"]},
    {"arg_pattern": r"[^\x00]+"},  # an operator pattern that admits anything
]


@pytest.mark.parametrize("rule", CHECKING_RULES)
@pytest.mark.parametrize(
    "args",
    [
        ["-s", "－－output", "x"],  # fullwidth hyphen-minus -> "--output"
        ["-s", "−o", "x"],  # minus sign -> "-o"
        ["-s", "‐‑output"],  # hyphen, non-breaking hyphen
        ["-s", "url　--output　x"],  # ideographic space splits the argument
        ["-s", "x＂ ＂--output＂ ＂y"],  # fullwidth quotes
        ["-s", "--", "＠build.rsp"],  # fullwidth '@' -> response file
        ["-s", "＊"],  # fullwidth '*' -> glob
        ["-s", "？", "～", "＇"],  # '?', '~', "'"
        ["-s", "一"],  # unmappable -> default char '?'
        ["-s", "\ud800"],  # lone surrogate
    ],
)
def test_best_fit_lookalikes_are_refused(tmp_path, rule, args):
    with pytest.raises(CommandDenied, match="ANSI code page"):
        _runner(tmp_path, **rule).run("cc", args)


def test_exact_ansi_argument_still_runs(tmp_path):
    arg = "café"
    try:
        arg.encode("mbcs")
    except UnicodeEncodeError:
        pytest.skip("the ANSI code page has no e-acute")
    (tmp_path / "echo.py").write_text("import sys; print(ascii(sys.argv[1:]))\n")
    runner = SafeCommandRunner(
        {"py": ExecRule(executable=sys.executable, allowed_options=["-I"])},
        cwd_roots=[str(tmp_path)],
    )
    out = runner.run("py", ["-I", "echo.py", arg, "a-b"], cwd=str(tmp_path))
    assert out.returncode == 0
    assert ascii([arg, "a-b"]) in out.stdout


def test_rule_without_argument_checks_is_unchanged(tmp_path):
    runner = _runner(tmp_path, max_args=4)
    out = runner.run("cc", ["-c", "import sys; print(ascii(sys.argv[1]))", "－－x"])
    assert out.returncode == 0
    assert ascii("－－x") in out.stdout
