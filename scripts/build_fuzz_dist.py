"""Build the agentsec-fuzz distribution (the fuzzer) next to the main wheel.

    python scripts/build_fuzz_dist.py [--outdir dist]

The main distribution (ai-agent-security-toolkit) excludes ``agentsec.fuzzer`` so production
installs do not carry the attack corpus and the deliberately vulnerable mock agents. This script
copies ``src/agentsec/fuzzer`` into a temporary project and builds it as ``agentsec-fuzz`` with the
same version, installing into the same ``agentsec`` package. It requires the main distribution
at that exact version. Uses the build backend already installed (``--no-isolation``), like the
release job.
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def version() -> str:
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    match = re.search(r'^version = "([^"]+)"', text, re.MULTILINE)
    if not match:
        raise SystemExit("no version in pyproject.toml")
    return match.group(1)


def pyproject(ver: str) -> str:
    return f'''[build-system]
requires = ["setuptools>=77.0", "wheel"]
build-backend = "setuptools.build_meta"

[project]
name = "agentsec-fuzz"
version = "{ver}"
description = "Prompt-injection fuzzer for LLM agents (agentsec fuzz): attack corpus, mutators, targets and reports."
readme = "README.md"
requires-python = ">=3.11"
license = "MIT"
dependencies = ["ai-agent-security-toolkit=={ver}"]

[project.urls]
Homepage = "https://github.com/DustyStudy/ai-agent-security-toolkit"

[tool.setuptools]
package-dir = {{"" = "src"}}
packages = ["agentsec.fuzzer"]
'''


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--outdir", default="dist", help="where to write the sdist and wheel")
    args = parser.parse_args()
    outdir = (ROOT / args.outdir).resolve()
    ver = version()
    with tempfile.TemporaryDirectory() as tmp:
        proj = Path(tmp)
        shutil.copytree(
            ROOT / "src" / "agentsec" / "fuzzer",
            proj / "src" / "agentsec" / "fuzzer",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        shutil.copy(ROOT / "LICENSE", proj / "LICENSE")
        (proj / "README.md").write_text(
            "# agentsec-fuzz\n\nThe prompt-injection fuzzer of the AI Agent Security Toolkit "
            "(`agentsec fuzz`, `fuzz-adaptive`, `fuzz-injecagent`, `fuzz-agentdojo`).\n"
            "Install with `pip install 'ai-agent-security-toolkit[fuzz]'`. Docs: "
            "https://github.com/DustyStudy/ai-agent-security-toolkit/blob/main/docs/EVAL.md\n",
            encoding="utf-8",
        )
        (proj / "pyproject.toml").write_text(pyproject(ver), encoding="utf-8")
        cmd = [sys.executable, "-m", "build", "--no-isolation", "--outdir", str(outdir), str(proj)]
        subprocess.run(cmd, check=True)  # noqa: S603 - fixed argument list, no shell
    print(f"built agentsec-fuzz {ver} into {outdir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
