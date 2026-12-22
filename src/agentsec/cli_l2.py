"""Deprecated: use :mod:`agentsec.commands.honeytoken`."""

import warnings

from agentsec.commands.honeytoken import *  # noqa: F403

warnings.warn(
    "agentsec.cli_l2 is deprecated; use agentsec.commands.honeytoken",
    DeprecationWarning,
    stacklevel=2,
)
