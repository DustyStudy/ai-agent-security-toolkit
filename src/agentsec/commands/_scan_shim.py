"""Shared check for the commands whose code ships in the agentsec-scan distribution."""

from __future__ import annotations

import importlib.util
import sys

INSTALL = 'pip install "ai-agent-security-toolkit[scan]"'


def have_scan() -> bool:
    """True when agentsec-scan is installed (or this is a source checkout).

    All of it: with only some modules, inventory would report no model-server findings.
    """
    from agentsec import configscan

    return configscan.INFRA and importlib.util.find_spec("agentsec.workflowscan") is not None


def need_scan(what: str) -> bool:
    """Print how to install agentsec-scan and return False when it is missing."""
    if have_scan():
        return True
    print(
        f"error: {what} is in the agentsec-scan package, which is not installed.\n  {INSTALL}",
        file=sys.stderr,
    )
    return False
