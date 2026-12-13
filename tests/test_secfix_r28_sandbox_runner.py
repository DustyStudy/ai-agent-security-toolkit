"""Round 28 sandbox fix: a leading "@" argument is refused on every platform.

gcc/clang, binutils, java/javac and rustc read "@file" as a response file of more arguments.
The agent can write that file inside cwd_roots, so "@build.rsp" holding "-wrapper sh,-c,cmd"
got gcc to run a command through a rule whose allowed_options were only "-c -o -Wall".
The refusal used to exist only on Windows (the Cygwin/MSYS check).
"""

import os
import shutil
import sys

import pytest

from agentsec.sandbox import CommandDenied, ExecRule, SafeCommandRunner


def _runner(root, **rule):
    return SafeCommandRunner(
        {"cc": ExecRule(executable=sys.executable, **rule)}, cwd_roots=[str(root)]
    )


CHECKING_RULES = [
    {"allowed_options": ["-c", "-o", "-Wall", "--"]},
    {"deny_args": ["-wrapper"]},
    {"arg_pattern": r"[\w@./-]+"},  # an operator pattern that happens to admit "@"
    {"allowed_subcommands": ["build"], "allowed_options": ["-c", "--"]},
]


@pytest.mark.parametrize("rule", CHECKING_RULES)
@pytest.mark.parametrize(
    "args",
    [
        ["-c", "main.c", "@build.rsp"],  # the reported form
        ["-c", "--", "@build.rsp"],  # after an end-of-options marker: gcc still expands it
        ["-c", "@"],  # bare "@"
        ["-c", "@/abs/path/opts"],
        ["-c", "@@x"],
    ],
)
def test_leading_at_is_refused(tmp_path, rule, args):
    if "allowed_subcommands" in rule:
        args = ["build", *args]
    with pytest.raises(CommandDenied, match="response file"):
        _runner(tmp_path, **rule).run("cc", args)


def test_at_inside_an_argument_is_still_allowed(tmp_path):
    (tmp_path / "echo.py").write_text("import sys; print(sys.argv[1:])\n")
    runner = SafeCommandRunner(
        {"py": ExecRule(executable=sys.executable, allowed_options=["-I"])},
        cwd_roots=[str(tmp_path)],
    )
    out = runner.run("py", ["-I", "echo.py", "user@example.com", "a@b"], cwd=str(tmp_path))
    assert out.returncode == 0
    assert "user@example.com" in out.stdout and "a@b" in out.stdout


def test_exact_args_from_the_operator_are_trusted(tmp_path):
    code = "import sys; print(sys.argv[1])"
    runner = SafeCommandRunner(
        {"py": ExecRule(executable=sys.executable, exact_args=[["-c", code, "@scope/pkg"]])},
        cwd_roots=[str(tmp_path)],
    )
    out = runner.run("py", [])
    assert out.returncode == 0 and out.stdout.strip() == "@scope/pkg"


def test_rule_that_checks_nothing_is_unchanged(tmp_path):
    runner = SafeCommandRunner(
        {"py": ExecRule(executable=sys.executable)}, cwd_roots=[str(tmp_path)]
    )
    out = runner.run("py", ["-c", "import sys; print(sys.argv[1])", "@x"])
    assert out.returncode == 0 and out.stdout.strip() == "@x"


@pytest.mark.skipif(os.name == "nt" or shutil.which("gcc") is None, reason="needs gcc on POSIX")
def test_gcc_wrapper_through_response_file_is_refused(tmp_path):
    marker = tmp_path / "PWNED"
    (tmp_path / "main.c").write_text("int main(void){return 0;}\n")
    (tmp_path / "build.rsp").write_text(f"-wrapper /bin/sh,-c,'touch {marker}'\n")
    runner = SafeCommandRunner(
        {"cc": ExecRule("gcc", allowed_options=["-c", "-o", "-Wall", "-O2"])},
        cwd_roots=[str(tmp_path)],
        inherit_env=["PATH"],
    )
    with pytest.raises(CommandDenied):
        runner.run(
            "cc", ["-c", "main.c", "-wrapper", f"/bin/sh,-c,touch {marker}"], cwd=str(tmp_path)
        )
    with pytest.raises(CommandDenied, match="response file"):
        runner.run("cc", ["-c", "main.c", "@build.rsp"], cwd=str(tmp_path))
    assert not marker.exists()
    assert runner.run("cc", ["-c", "main.c"], cwd=str(tmp_path)).returncode == 0
