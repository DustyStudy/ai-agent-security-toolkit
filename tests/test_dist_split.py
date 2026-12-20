"""The core wheel excludes what ships in agentsec-scan / agentsec-litellm; each new wheel is
self-contained and the scan commands tell a core-only install how to get the rest."""

from __future__ import annotations

import ast
import importlib.util
import re
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import build_litellm_dist  # noqa: E402
import build_scan_dist  # noqa: E402

pytest.importorskip("build")
pytest.importorskip("setuptools")


def _split_modules() -> set[tuple[str, str]]:
    tree = ast.parse((ROOT / "setup.py").read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "SPLIT_MODULES":
            return set(ast.literal_eval(node.value))
    raise AssertionError("SPLIT_MODULES not found in setup.py")


def _wheel_names(wheel: Path) -> list[str]:
    with zipfile.ZipFile(wheel) as z:
        return z.namelist()


def _file_paths(paths: list[str]) -> set[str]:
    """Wheel paths a build script ships (files, and every file under a folder)."""
    out: set[str] = set()
    for rel in paths:
        src = ROOT / "src" / rel
        if src.is_dir():
            out |= {
                p.relative_to(ROOT / "src").as_posix()
                for p in src.rglob("*.py")
                if "__pycache__" not in p.parts
            }
        else:
            out.add(rel)
    return out


def test_setup_list_matches_the_build_scripts():
    shipped = {
        p
        for p in _file_paths(build_scan_dist.PATHS + build_litellm_dist.PATHS)
        if "/infra/" not in p
    }
    skipped = {f"{pkg.replace('.', '/')}/{mod}.py" for pkg, mod in _split_modules()}
    assert shipped == skipped


@pytest.fixture(scope="module")
def wheels(tmp_path_factory) -> dict[str, Path]:
    out = tmp_path_factory.mktemp("dist")
    run = lambda *cmd: subprocess.run([sys.executable, *cmd], check=True, cwd=ROOT)  # noqa: E731, S603
    run("-m", "build", "--no-isolation", "--wheel", "--outdir", str(out))
    run("scripts/build_scan_dist.py", "--outdir", str(out))
    run("scripts/build_litellm_dist.py", "--outdir", str(out))
    found = {w.name.split("-")[0]: w for w in out.glob("*.whl")}
    assert set(found) == {"ai_agent_security_toolkit", "agentsec_scan", "agentsec_litellm"}
    return found


def test_core_wheel_has_none_of_the_moved_modules(wheels):
    names = set(_wheel_names(wheels["ai_agent_security_toolkit"]))
    moved = _file_paths(build_scan_dist.PATHS + build_litellm_dist.PATHS)
    assert not names & moved
    assert "agentsec/configscan/__init__.py" in names
    assert "agentsec/integrations/litellm_policy/__init__.py" in names  # the gateway needs it
    assert "agentsec/integrations/litellm_textcalls.py" in names


def test_core_wheel_ships_the_console_script_shim(wheels):
    with zipfile.ZipFile(wheels["ai_agent_security_toolkit"]) as z:
        assert "_agentsec_entry.py" in z.namelist()
        eps = z.read(next(n for n in z.namelist() if n.endswith("entry_points.txt"))).decode()
    assert "agentsec = _agentsec_entry:main" in eps


@pytest.mark.parametrize(
    ("key", "paths"),
    [("agentsec_scan", build_scan_dist.PATHS), ("agentsec_litellm", build_litellm_dist.PATHS)],
)
def test_split_wheel_holds_only_its_files(wheels, key, paths):
    names = {n for n in _wheel_names(wheels[key]) if n.startswith("agentsec/")}
    assert names == _file_paths(paths)  # also: no agentsec/__init__.py of its own


def test_split_wheels_require_the_same_core_version(wheels):
    version = re.search(r'^version = "([^"]+)"', (ROOT / "pyproject.toml").read_text(), re.M)[1]
    for key in ("agentsec_scan", "agentsec_litellm"):
        with zipfile.ZipFile(wheels[key]) as z:
            meta = z.read(next(n for n in z.namelist() if n.endswith("METADATA"))).decode()
        assert f"Requires-Dist: ai-agent-security-toolkit=={version}" in meta
    with zipfile.ZipFile(wheels["agentsec_litellm"]) as z:
        meta = z.read(next(n for n in z.namelist() if n.endswith("METADATA"))).decode()
    assert "Requires-Dist: litellm[proxy]==" in meta


def test_core_extras_forward_to_the_split_wheels():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    version = re.search(r'^version = "([^"]+)"', text, re.M)[1]
    assert f'scan = ["agentsec-scan=={version}"]' in text
    assert f'litellm = ["agentsec-litellm=={version}"]' in text
    assert "litellm[proxy]" not in text


def _core_only(tmp_path, wheel: Path) -> Path:
    """Unpack the core wheel into a folder (no scan, no litellm) and return it."""
    target = tmp_path / "core"
    with zipfile.ZipFile(wheel) as z:
        z.extractall(target)
    return target


def test_core_wheel_scan_commands_point_at_the_extra(wheels, tmp_path):
    core = _core_only(tmp_path, wheels["ai_agent_security_toolkit"])
    for argv in (["scan-workflows"], ["inventory"], ["scan-config", "--vector-db"]):
        proc = subprocess.run(  # noqa: S603
            [
                sys.executable,
                "-I",
                "-c",
                "import sys; sys.path.insert(0, sys.argv[1]);"
                "from agentsec.cli import main; sys.exit(main(sys.argv[2:]))",
                str(core),
                *argv,
            ],
            capture_output=True,
            text=True,
            cwd=tmp_path,
            check=False,
        )
        assert proc.returncode != 0, proc.stdout
        assert 'pip install "ai-agent-security-toolkit[scan]"' in proc.stderr, proc.stderr


def test_core_wheel_imports_without_infra(wheels, tmp_path):
    core = _core_only(tmp_path, wheels["ai_agent_security_toolkit"])
    code = (
        "import sys; sys.path.insert(0, sys.argv[1]);"
        "import agentsec.configscan as c, agentsec.corpus;"
        "assert c.INFRA is False and not c.ENTRY_CHECKS"
    )
    subprocess.run([sys.executable, "-I", "-c", code, str(core)], check=True, cwd=tmp_path)  # noqa: S603


def test_source_checkout_still_registers_the_infra_check():
    import agentsec.configscan as c

    assert importlib.util.find_spec("agentsec.configscan.infra") is not None
    assert c.INFRA and c._check_model_servers in c.ENTRY_CHECKS
