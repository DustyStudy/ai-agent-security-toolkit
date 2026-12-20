"""Deprecated: use :mod:`agentsec.commands.evaluate`."""

import warnings

from agentsec.commands.evaluate import *  # noqa: F403
from agentsec.commands.inventory import cmd_inventory  # noqa: F401

warnings.warn(
    "agentsec.cli_l8 is deprecated; use agentsec.commands.evaluate",
    DeprecationWarning,
    stacklevel=2,
)
