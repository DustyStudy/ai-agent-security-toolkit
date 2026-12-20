"""Shared builder for the split distributions (agentsec-scan, agentsec-litellm).

Like ``build_fuzz_dist.py``: copy the listed files of ``src/agentsec`` into a temporary project,
build it with the same version, and require the main distribution at exactly that version. Both
distributions install into the ``agentsec`` package of the main one (no ``agentsec/__init__.py``
of their own). Uses the build backend already installed (``--no-isolation``).
"""

from __future__ import annotations

import json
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


def build(
    name: str,
    description: str,
    readme: str,
    paths: list[str],
    outdir: Path,
    extra_deps: list[str] | None = None,
) -> None:
    """``paths``: files or folders under ``src/``, e.g. ``agentsec/workflowscan.py``."""
    ver = version()
    deps = [f"ai-agent-security-toolkit=={ver}", *(extra_deps or [])]
    modules = [p[:-3].replace("/", ".") for p in paths if p.endswith(".py")]
    packages = [p.replace("/", ".") for p in paths if not p.endswith(".py")]
    with tempfile.TemporaryDirectory() as tmp:
        proj = Path(tmp)
        for rel in paths:
            src, dst = ROOT / "src" / rel, proj / "src" / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            if src.is_dir():
                shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
            else:
                shutil.copy(src, dst)
        shutil.copy(ROOT / "LICENSE", proj / "LICENSE")
        (proj / "README.md").write_text(readme, encoding="utf-8")
        # JSON strings are valid TOML basic strings, so json.dumps writes the values safely.
        (proj / "pyproject.toml").write_text(
            "[build-system]\n"
            'requires = ["setuptools>=77.0", "wheel"]\n'
            'build-backend = "setuptools.build_meta"\n\n'
            "[project]\n"
            f"name = {json.dumps(name)}\n"
            f"version = {json.dumps(ver)}\n"
            f"description = {json.dumps(description)}\n"
            'readme = "README.md"\n'
            'requires-python = ">=3.11"\n'
            'license = "MIT"\n'
            f"dependencies = {json.dumps(deps)}\n\n"
            "[project.urls]\n"
            'Homepage = "https://github.com/DustyStudy/ai-agent-security-toolkit"\n\n'
            "[tool.setuptools]\n"
            'package-dir = {"" = "src"}\n'
            f"packages = {json.dumps(packages)}\n"
            f"py-modules = {json.dumps(modules)}\n",
            encoding="utf-8",
        )
        cmd = [sys.executable, "-m", "build", "--no-isolation", "--outdir", str(outdir), str(proj)]
        subprocess.run(cmd, check=True)  # noqa: S603 - fixed argument list, no shell
    print(f"built {name} {ver} into {outdir}")
