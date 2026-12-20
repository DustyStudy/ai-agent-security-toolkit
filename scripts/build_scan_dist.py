"""Build the agentsec-scan distribution next to the main wheel.

    python scripts/build_scan_dist.py [--outdir dist]

Holds the infrastructure linting (model servers, Docker/Compose, vector databases), the GitHub
workflow scanner and the agent inventory. MCP/hook configuration pinning stays in the main
distribution. See ``scripts/_split_dist.py``.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _split_dist import ROOT, build  # noqa: E402

PATHS = [
    "agentsec/configscan/infra",
    "agentsec/workflowscan.py",
    "agentsec/inventory.py",
]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--outdir", default="dist", help="where to write the sdist and wheel")
    args = parser.parse_args()
    build(
        "agentsec-scan",
        "Infrastructure, workflow and inventory scanners for the AI Agent Security Toolkit.",
        "# agentsec-scan\n\nModel-server, Docker/Compose and vector-database linting, the GitHub "
        "workflow scanner and the agent inventory of the AI Agent Security Toolkit "
        "(`agentsec scan-workflows`, `inventory`, `scan-config --vector-db`).\n"
        "Install with `pip install 'ai-agent-security-toolkit[scan]'`.\n",
        PATHS,
        (ROOT / args.outdir).resolve(),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
