"""Load third-party extensions from Python entry points, but only the ones config names.

A package offers a plugin by declaring an entry point in one of :data:`GROUPS`::

    [project.entry-points."agentsec.scanners"]
    acme = "acme_agentsec:AcmeScanner"

and config turns it on with ``plugins: {allow: ["agentsec.scanners:acme"]}``.
Installing a package never turns its plugins on: :func:`load` returns only the entry points
named in the ``allow`` list (config key ``plugins.allow``, entries ``<group>:<name>``). An allowed name that
is not installed, or that two installed packages both claim in the same group, is an error,
so a missing control or a look-alike package fails loudly instead of being skipped.

What each group's object must provide is up to the component that uses it:

* ``agentsec.scanners`` - ``scan(text) -> ScanResult``-like (``flagged``, ``score``,
  ``signals``); run by :class:`~agentsec.middleware.pipeline.AgentMiddleware` on input.
* ``agentsec.validators`` - an :class:`~agentsec.middleware.validators.OutputValidator`.
* ``agentsec.redactors`` - ``redact(text) -> str`` (or a plain callable); output only.
* ``agentsec.sinks``, ``agentsec.targets``, ``agentsec.approvers`` - audit sinks, fuzz
  targets and approval hooks; see the components that load them.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from importlib.metadata import EntryPoint, entry_points
from typing import Any

__all__ = ["GROUPS", "PluginError", "allow_list", "instance", "load"]

GROUPS = frozenset(
    {
        "agentsec.scanners",
        "agentsec.validators",
        "agentsec.redactors",
        "agentsec.sinks",
        "agentsec.targets",
        "agentsec.approvers",
    }
)


class PluginError(RuntimeError):
    """An allowed plugin is missing, ambiguous, or failed to load."""


def allow_list(config: Mapping[str, Any] | None) -> list[str]:
    """``config["plugins"]["allow"]`` as a list of names; empty when the key is absent."""
    plugins = (config or {}).get("plugins")
    if plugins is None:
        return []
    if not isinstance(plugins, Mapping):
        raise PluginError("config key 'plugins' must be a mapping")
    allow = plugins.get("allow")
    if allow is None:
        return []
    if not isinstance(allow, list) or not all(isinstance(n, str) and n for n in allow):
        raise PluginError("config key 'plugins.allow' must be a list of plugin names")
    return list(allow)


def load(group: str, allow: Iterable[str]) -> dict[str, object]:
    """The objects behind the entry points in ``group`` that ``allow`` names.

    ``allow`` holds group-qualified names, ``agentsec.scanners:acme``: a bare ``acme`` would
    also admit a package that registers ``acme`` as, say, an approver. Nothing else installed
    is imported.
    """
    if group not in GROUPS:
        raise PluginError(f"unknown plugin group {group!r}; expected one of {sorted(GROUPS)}")
    wanted: set[str] = set()
    for entry in allow:
        g, sep, name = entry.rpartition(":")
        if not sep or g not in GROUPS or not name:
            raise PluginError(
                f"plugins.allow entry {entry!r} must be '<group>:<name>', group in {sorted(GROUPS)}"
            )
        if g == group:
            wanted.add(name)
    if not wanted:
        return {}
    found: dict[str, list[EntryPoint]] = {}
    for ep in entry_points(group=group):
        if ep.name in wanted:
            found.setdefault(ep.name, []).append(ep)
    out: dict[str, object] = {}
    for name in sorted(wanted):
        eps = found.get(name, [])
        if not eps:
            raise PluginError(f"plugin {group}:{name} is allowed but not installed")
        if len({ep.value for ep in eps}) > 1:
            dists = sorted({_dist(ep) for ep in eps})
            raise PluginError(f"plugin {group}:{name} is claimed by several packages: {dists}")
        try:
            out[name] = eps[0].load()
        except Exception as exc:  # noqa: BLE001 - any import failure means the control is absent
            raise PluginError(f"plugin {group}:{name} failed to load: {exc}") from exc
    return out


def instance(obj: object) -> object:
    """A loaded plugin ready to use: a class is instantiated with no arguments."""
    return obj() if isinstance(obj, type) else obj


def _dist(ep: EntryPoint) -> str:
    dist = getattr(ep, "dist", None)
    return getattr(dist, "name", None) or ep.value
