"""Provenance labels carried by each value, not by the session."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

_MAX_DEPTH = 64
# Values that can't hold a label. bool is an int.
_PLAIN = (str, bytes, int, float, complex, type(None))


@dataclass(frozen=True)
class Label:
    """Where a value came from. ``untrusted``: an attacker may have written it (a web page, an
    email, a tool's output). ``sensitive``: it must not reach a public sink. Labels join with
    ``|``: a value built from several inherits every source and both flags."""

    sources: frozenset[str] = frozenset()
    untrusted: bool = False
    sensitive: bool = False

    def __or__(self, other: Label) -> Label:
        return Label(
            self.sources | other.sources,
            self.untrusted or other.untrusted,
            self.sensitive or other.sensitive,
        )


TRUSTED = Label()
# What a value too deep to walk is labeled: anything, so every check refuses it.
UNREADABLE = Label(frozenset({"unreadable"}), untrusted=True, sensitive=True)


@dataclass(frozen=True)
class Labeled:
    """A value with its label. Unwrap it with :func:`unwrap` before handing it to code that
    does not know about labels."""

    value: Any
    label: Label


def trusted(value: Any, source: str = "user") -> Labeled:
    return Labeled(value, Label(frozenset({source})))


def untrusted(value: Any, source: str) -> Labeled:
    return Labeled(value, Label(frozenset({source}), untrusted=True))


def sensitive(value: Any, source: str) -> Labeled:
    return Labeled(value, Label(frozenset({source}), sensitive=True))


def label_of(value: Any) -> Label:
    """The join of every label inside ``value`` (Labeled values nested in dicts, lists and
    tuples). A plain value with no label inside is TRUSTED: label untrusted data where it
    enters, as :class:`~agentsec.flow.plan.Executor` does for tool results. Any other kind
    of object (a deque, a dataclass, a dict view) may hide a label, so it is labeled
    UNREADABLE, as is a value nested too deep to walk."""
    out = TRUSTED
    seen: set[int] = set()  # a shared sub-structure is walked once
    stack: list[tuple[Any, int]] = [(value, 0)]
    while stack:
        v, depth = stack.pop()
        if isinstance(v, _PLAIN):
            continue
        if depth > _MAX_DEPTH:
            return out | UNREADABLE
        if id(v) in seen:
            continue
        seen.add(id(v))
        if isinstance(v, Labeled):
            out = out | v.label
            stack.append((v.value, depth + 1))
        elif isinstance(v, Mapping):
            stack.extend((x, depth + 1) for kv in v.items() for x in kv)
        elif isinstance(v, list | tuple | set | frozenset):
            stack.extend((x, depth + 1) for x in v)
        else:
            return out | UNREADABLE
    return out


def unwrap(value: Any, _depth: int = 0) -> Any:
    """``value`` with every :class:`Labeled` replaced by its plain value."""
    if _depth > _MAX_DEPTH:
        raise ValueError("value nested too deep to unwrap")
    if isinstance(value, Labeled):
        return unwrap(value.value, _depth + 1)
    if isinstance(value, Mapping):
        return {unwrap(k, _depth + 1): unwrap(v, _depth + 1) for k, v in value.items()}
    if isinstance(value, list):
        return [unwrap(v, _depth + 1) for v in value]
    if isinstance(value, tuple):
        return tuple(unwrap(v, _depth + 1) for v in value)
    return value


def derive(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Labeled:
    """``fn`` applied to the plain values, labeled with the join of every input's label."""
    label = label_of((args, kwargs))
    return Labeled(fn(*unwrap(args), **unwrap(kwargs)), label)
