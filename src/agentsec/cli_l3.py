"""Deprecated: use :mod:`agentsec.commands.audit_keys`."""

import warnings

from agentsec.commands.audit_keys import *  # noqa: F403
from agentsec.commands.audit_keys import verify as _verify  # noqa: F401

warnings.warn(
    "agentsec.cli_l3 is deprecated; use agentsec.commands.audit_keys",
    DeprecationWarning,
    stacklevel=2,
)
