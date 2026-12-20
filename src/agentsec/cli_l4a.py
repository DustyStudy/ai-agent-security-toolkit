"""Deprecated: use :mod:`agentsec.commands.profiles`."""

import warnings

from agentsec.commands.profiles import *  # noqa: F403

warnings.warn(
    "agentsec.cli_l4a is deprecated; use agentsec.commands.profiles",
    DeprecationWarning,
    stacklevel=2,
)
