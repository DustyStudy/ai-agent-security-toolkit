"""L7: the CLI works on a production install without the agentsec-fuzz distribution.

Each case runs in a fresh interpreter where ``import agentsec.fuzzer`` fails, as it does when
only the main wheel is installed."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

SRC = str(Path(__file__).resolve().parents[1] / "src")
RUN = (
    "import sys; sys.path.insert(0, sys.argv[1]); sys.modules['agentsec.fuzzer'] = None\n"
    "from agentsec.cli import main\n"
    "sys.exit(main(sys.argv[2:]))\n"
)


def _cli(*argv: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-c", RUN, SRC, *argv], capture_output=True, text=True, timeout=120
    )


def test_help_and_other_commands_work_without_the_fuzzer(tmp_path):
    assert _cli("--help").returncode == 0
    assert _cli("policy", "--help").returncode == 0
    log = tmp_path / "audit.jsonl"
    log.write_text("", encoding="utf-8")
    done = _cli("audit", "verify", str(log), "--allow-empty")
    assert done.returncode == 0, done.stderr


@pytest.mark.parametrize(
    "argv",
    [
        ("fuzz",),
        ("fuzz", "--target", "builtin:guarded", "--max-asr", "0"),
        ("fuzz-adaptive", "--rounds", "1"),
        ("fuzz-injecagent", "--target", "builtin:guarded"),
    ],
)
def test_fuzz_commands_say_how_to_install_the_fuzzer(argv):
    done = _cli(*argv)
    assert done.returncode == 2
    assert "agentsec fuzz needs the fuzzer: pip install 'ai-agent-security-toolkit[fuzz]'" in (
        done.stderr
    )
    assert "Traceback" not in done.stderr
