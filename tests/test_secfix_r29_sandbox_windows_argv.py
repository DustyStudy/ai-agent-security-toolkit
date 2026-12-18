"""Round 29 sandbox fix: Windows best-fit look-alikes in arguments are refused.

A program with an ANSI main() (every MinGW/msvcrt tool, such as Git for Windows'
mingw64\\bin\\curl.exe) gets its command line converted to the ANSI code page with best-fit
mapping. U+FF0D/U+2010/U+2011/U+2212 become '-', U+FF02 '"', U+3000 ' ', U+FF20 '@', so
"\\uff0d\\uff0doutput" passed allowed_options and deny_args as a positional argument and curl
received "--output". A rule that checks its arguments now refuses any argument whose best-fit
ANSI form gains ASCII syntax: a look-alike, or a leading glob "?" from an unmappable character.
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
        ["-s", "xα"],  # Greek alpha -> 'a': a look-alike letter
        ["-s", "x∕y"],  # division slash -> '/'
        ["-s", "x＼y"],  # fullwidth backslash -> '\'
    ],
)
def test_best_fit_lookalikes_are_refused(tmp_path, rule, args):
    with pytest.raises(CommandDenied, match="ANSI code page|denied|allowed_options"):
        _runner(tmp_path, **rule).run("cc", args)


def _not_in_ansi(text):
    try:
        text.encode("mbcs")
    except UnicodeEncodeError:
        return
    pytest.skip("the ANSI code page holds this text exactly")


# Review B5: text the code page cannot hold becomes the default char '?', not ASCII syntax, so it
# is allowed unless a '?' could glob into an option: a leading one, or after a leading -, /, \, ~.
@pytest.mark.parametrize("rule", CHECKING_RULES)
@pytest.mark.parametrize(
    "args",
    [
        ["-s", "\u4fee\u6b63"],  # "??" could glob to a file named "-o"
        ["-s", "\u041f\u0440\u0438\u0432\u0435\u0442 x"],
        ["-s", "x", "--", "-\u4fee"],  # "-?" could glob to "-o"
        ["-s", "\\\u4fee"],
        ["-s", "/\u4fee"],
    ],
)
def test_leading_default_char_is_refused(tmp_path, rule, args):
    _not_in_ansi("\u4fee\u6b63\u041f")
    with pytest.raises(CommandDenied, match="ANSI code page|allowed_options"):
        _runner(tmp_path, **rule).run("cc", args)


def test_cjk_and_cyrillic_text_runs(tmp_path):
    texts = [
        "fix: \u4fee\u6b63",  # a commit message
        "docs/\u4fee\u6b63.md",  # a relative path
        "C:\\data\\\u0444\u0430\u0439\u043b.txt",
        "x \u041f\u0440\u0438\u0432\u0435\u0442 \u03bf\u03ba",
    ]
    _not_in_ansi("\u4fee\u6b63\u0444")
    (tmp_path / "echo.py").write_text("import sys; print(ascii(sys.argv[1:]))\n")
    runner = SafeCommandRunner(
        {"py": ExecRule(executable=sys.executable, allowed_options=["-I"])},
        cwd_roots=[str(tmp_path)],
    )
    out = runner.run("py", ["-I", "echo.py", *texts], cwd=str(tmp_path))
    assert out.returncode == 0
    assert ascii(texts) in out.stdout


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
