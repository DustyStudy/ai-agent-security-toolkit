"""Tool-policy files: the versioned loader and the v1 -> v2 migration.

Every policy file goes through :func:`load_policy`. A file with no ``version`` or
``version: 1`` is v1: it is migrated in memory and one ``DeprecationWarning`` names
``agentsec policy migrate``, which rewrites the file. A file from a newer agentsec (a
``version`` above :data:`POLICY_VERSION`) is refused with an "upgrade agentsec" error rather
than read with keys this version does not know. The keys are documented by the JSON Schema
``agentsec/schemas/policy-v2.json``.

v2 has the same keys as v1; the version number is what changes, so that a key added after
1.0 can be refused clearly by an older agentsec.
"""

from __future__ import annotations

import os
import re
import warnings
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from agentsec import __version__
from agentsec.sandbox.policy import Policy, PolicyError, load_yaml_strict

__all__ = [
    "POLICY_VERSION",
    "PolicyError",
    "check_version",
    "load_policy",
    "migrate",
    "migrate_text",
    "needs_migration",
]

POLICY_VERSION = 2

_MIGRATE_HINT = "run `agentsec policy migrate` to rewrite it"


def check_version(data: Mapping[str, Any]) -> int:
    """The policy's schema version (1 when absent); raises PolicyError when it is not one
    this agentsec reads."""
    version = data.get("version", 1)
    if isinstance(version, bool) or not isinstance(version, int):
        raise PolicyError("version must be an integer")
    if version > POLICY_VERSION:
        raise PolicyError(
            f"policy version {version} needs a newer agentsec (this is {__version__}); "
            "upgrade agentsec"
        )
    if version < 1:
        raise PolicyError(f"policy version {version} is not valid; use version: {POLICY_VERSION}")
    return version


def needs_migration(data: Mapping[str, Any]) -> bool:
    return check_version(data) < POLICY_VERSION


def migrate(data: Mapping[str, Any]) -> dict[str, Any]:
    """``data`` as a v2 policy mapping (a new dict; v2 input is returned as a copy)."""
    check_version(data)
    out = dict(data)
    out["version"] = POLICY_VERSION
    return out


_VERSION_LINE = re.compile(r"^version[ \t]*:[^\n#]*", re.MULTILINE)


def migrate_text(text: str) -> str:
    """A v1 policy file's text rewritten as v2, keeping its comments and layout."""
    data = load_yaml_strict(text) or {}
    if not isinstance(data, Mapping):
        raise PolicyError("policy must be a mapping")
    if not needs_migration(data):
        return text
    if "version" in data:
        new, count = _VERSION_LINE.subn(f"version: {POLICY_VERSION}", text, count=1)
        if count:
            out = new
        else:  # a version key written another way (flow style, quoted key): re-emit it
            raise PolicyError("cannot find the top-level 'version:' line; edit it by hand")
    else:
        # After the leading comment block, so a file's header comment stays first.
        lines = text.splitlines(keepends=True)
        at = 0
        while at < len(lines) and (lines[at].startswith("#") or not lines[at].strip()):
            at += 1
        if at and lines[at - 1].strip():
            lines.insert(at, "\n")
            at += 1
        lines.insert(at, f"version: {POLICY_VERSION}\n")
        out = "".join(lines)
    migrated = load_yaml_strict(out) or {}
    if not isinstance(migrated, Mapping) or migrate(data) != dict(migrated):
        raise PolicyError("the rewritten policy does not match the original; edit it by hand")
    return out


def load_policy(
    source: str | os.PathLike[str] | Mapping[str, Any], *, profile: str | None = None
) -> Policy:
    """A :class:`Policy` from a file path or a parsed mapping, migrating v1 in memory.

    ``profile`` fills in the ``profile`` key when the policy names none (an explicit key wins),
    as the gateway, the PDP and the LiteLLM plugin do with their own profile.
    """
    if isinstance(source, Mapping):
        data: Any = source
        where = "policy"
    else:
        where = os.fspath(source)
        with Path(source).open(encoding="utf-8") as fh:
            data = load_yaml_strict(fh)
    if data is None:
        data = {}
    if not isinstance(data, Mapping):
        raise PolicyError("policy must be a mapping")
    data = dict(data)
    if profile is not None and data.get("profile") is None:  # a blank `profile:` names none
        data["profile"] = profile
    if needs_migration(data):
        warnings.warn(
            f"{where} is a version 1 policy; it still loads, but {_MIGRATE_HINT} "
            f"(version: {POLICY_VERSION})",
            DeprecationWarning,
            stacklevel=2,
        )
        data = migrate(data)
    return Policy.from_dict(data)
