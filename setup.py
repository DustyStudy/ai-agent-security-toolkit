"""Keep the modules that ship in agentsec-scan and agentsec-litellm out of the main wheel.

``packages.find`` can drop whole packages (the fuzzer, ``configscan.infra``) but not single
modules, so this build step skips them. ``scripts/build_scan_dist.py`` and
``scripts/build_litellm_dist.py`` ship the same files; ``tests/test_dist_split.py`` checks the
lists stay in step. A source checkout (``pip install -e .``) still has every module.
"""

from setuptools import setup
from setuptools.command.build_py import build_py

SPLIT_MODULES = {
    # agentsec-scan
    ("agentsec", "workflowscan"),
    ("agentsec", "inventory"),
    # agentsec-litellm
    ("agentsec.integrations", "litellm"),
    ("agentsec.integrations", "litellm_gate"),
    ("agentsec.integrations", "litellm_preflight"),
    ("agentsec.integrations", "litellm_rag"),
}


class BuildPy(build_py):
    def find_package_modules(self, package, package_dir):  # type: ignore[no-untyped-def]
        found = super().find_package_modules(package, package_dir)
        return [m for m in found if (m[0], m[1]) not in SPLIT_MODULES]


setup(cmdclass={"build_py": BuildPy})
