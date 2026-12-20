"""Load third-party extensions from Python entry points, but only the ones config names.

A package offers a plugin by declaring an entry point in one of :data:`GROUPS`::

    [project.entry-points."agentsec.scanners"]
    acme = "acme_agentsec:AcmeScanner"

and config turns it on with ``plugins: {allow: ["agentsec.scanners:acme"]}``.
Installing a package never turns its plugins on: :func:`load` returns only the entry points
named in the ``allow`` list (config key ``plugins.allow``, entries ``<group>:<name>``). An allowed name that
is not installed, or that two installed packages both claim in the same group, is an error,
so a missing control or a look-alike package fails loudly instead of being skipped.

What each group's object must provide is a Protocol in :mod:`agentsec.protocols`, and
:func:`load` refuses an object that does not fit it (a class is checked by its methods):

* ``agentsec.scanners`` - :class:`~agentsec.protocols.Scanner`; run by
  :class:`~agentsec.middleware.pipeline.AgentMiddleware` on input.
* ``agentsec.validators`` - :class:`~agentsec.protocols.Validator`.
* ``agentsec.redactors`` - :class:`~agentsec.protocols.Redactor` (or a plain callable).
* ``agentsec.sinks`` - :class:`~agentsec.protocols.Sink`.
* ``agentsec.approvers`` - a factory, ``factory(**settings) -> Approver``.
* ``agentsec.targets`` - :class:`~agentsec.protocols.Target`.
* ``agentsec.policy_checks`` - :class:`~agentsec.protocols.PolicyCheck`.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from importlib.metadata import EntryPoint, entry_points
from typing import Any

from agentsec import protocols

__all__ = ["GROUPS", "PROTOCOLS", "PluginError", "allow_list", "check", "instance", "load"]

# The Protocol each group's objects must fit; None: only "callable" is checked.
PROTOCOLS: dict[str, type | None] = {
    "agentsec.scanners": protocols.Scanner,
    "agentsec.validators": protocols.Validator,
    "agentsec.redactors": protocols.Redactor,
    "agentsec.sinks": protocols.Sink,
    "agentsec.targets": None,  # a callable: AttackInput -> TargetResponse
    "agentsec.approvers": None,  # a factory: settings -> Approver
    "agentsec.policy_checks": protocols.PolicyCheck,
}
GROUPS = frozenset(PROTOCOLS)
# The protocol's methods, checked on a class as well as an instance.
_METHODS: dict[str, tuple[str, ...]] = {
    "agentsec.scanners": ("scan",),
    "agentsec.validators": ("check", "sanitize"),
    "agentsec.redactors": ("redact",),
    "agentsec.sinks": ("write",),
    "agentsec.policy_checks": ("check",),
}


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
        if len(eps) > 1:
            dists = sorted({_dist(ep) for ep in eps})
            raise PluginError(f"plugin {group}:{name} is claimed by several packages: {dists}")
        try:
            out[name] = eps[0].load()
        except Exception as exc:  # noqa: BLE001 - any import failure means the control is absent
            raise PluginError(f"plugin {group}:{name} failed to load: {exc}") from exc
        check(group, name, out[name])
    return out


def check(group: str, name: str, obj: object) -> None:
    """Raise PluginError unless ``obj`` (a class, factory or instance) fits ``group``'s
    Protocol in :mod:`agentsec.protocols`."""
    proto = PROTOCOLS[group]
    if proto is None or (proto is protocols.Redactor and callable(obj)):
        if not callable(obj):
            raise PluginError(f"plugin {group}:{name} is not callable (see agentsec.protocols)")
        return
    missing = [m for m in _METHODS[group] if not callable(getattr(obj, m, None))]
    if missing:
        raise PluginError(
            f"plugin {group}:{name} has no {', '.join(f'{m}()' for m in missing)}; "
            f"it must fit {proto.__name__} (see agentsec.protocols)"
        )


def instance(obj: object) -> object:
    """A loaded plugin ready to use: a class is instantiated with no arguments."""
    return obj() if isinstance(obj, type) else obj


def _dist(ep: EntryPoint) -> str:
    dist = getattr(ep, "dist", None)
    return getattr(dist, "name", None) or ep.value
