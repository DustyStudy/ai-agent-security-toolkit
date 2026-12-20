"""Deprecated: use :mod:`agentsec.commands.pdp`."""

import warnings

from agentsec.commands.pdp import *  # noqa: F403

warnings.warn(
    "agentsec.cli_l5 is deprecated; use agentsec.commands.pdp",
    DeprecationWarning,
    stacklevel=2,
)
