"""The fuzz summary line says utility is n/a for the built-in simulators."""

from agentsec.cli import main


def test_builtin_target_prints_utility_na(capsys):
    assert main(["fuzz", "--target", "builtin:guarded", "--quiet", "--max-cases", "5"]) == 0
    out = capsys.readouterr().out
    assert "utility n/a (simulator)" in out
    assert "benign FP rate" in out
