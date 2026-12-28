"""The head of a rule: a pattern, read within one line, that matches wherever the rule can start.

A guard's check scans up to 40 readings of one answer, and a scan makes several passes, over texts
that share most of their lines. Where a head matches depends on its line alone, so it is found once
per line (see scan._Lines) and each rule is tried only there. ``head_of`` runs in
scripts/gen_redact_analysis.py; the generated table holds what it returns."""

from __future__ import annotations

import re
from collections.abc import Iterable
from re import _constants as _c
from re import _parser
from typing import Any

_NL = 10
_REPEATS = {_c.MAX_REPEAT: "", _c.MIN_REPEAT: "?", _c.POSSESSIVE_REPEAT: "+"}
_CATEGORY = {
    _c.CATEGORY_DIGIT: r"\d",
    _c.CATEGORY_NOT_DIGIT: r"\D",
    _c.CATEGORY_SPACE: r"\s",
    _c.CATEGORY_NOT_SPACE: r"\S",
    _c.CATEGORY_WORD: r"\w",
    _c.CATEGORY_NOT_WORD: r"\W",
}
_HOLDS_NL = (_c.CATEGORY_NOT_DIGIT, _c.CATEGORY_SPACE, _c.CATEGORY_NOT_WORD)
# A longer repeat of anything but blanks ends the head: heads are tried at every start, overlaps
# too, so one that read on through the next starts ("sk-ant-sk-ant-...") would cost runs squared.
_LIMIT = 256
_FLAGS = ((re.I, "i"), (re.M, "m"), (re.S, "s"))


class _Stop(Exception):
    """An element that is no function of the line it is read on."""


def _char(code: int) -> str:
    return (
        re.escape(chr(code)) if 32 < code < 127 else f"\\x{code:02x}" if code < 256 else chr(code)
    )


def _set(av: Iterable[tuple[Any, Any]]) -> tuple[str, bool]:
    """A character class's source and whether it holds a line feed."""
    out, negated, held = "", False, False
    for op, a in av:
        if op is _c.NEGATE:
            negated = True
        elif op is _c.LITERAL:
            out += _char(a)
            held |= a == _NL
        elif op is _c.RANGE:
            out += f"{_char(a[0])}-{_char(a[1])}"
            held |= a[0] <= _NL <= a[1]
        elif op is _c.CATEGORY:
            out += _CATEGORY[a]
            held |= a in _HOLDS_NL
        else:
            raise _Stop
    return f"[{'^' * negated}{out}]", held != negated


def _head(items: Iterable[tuple[Any, Any]], flags: int, ahead: bool = False) -> tuple[str, bool]:
    """The source of a sequence up to its first element that may read past the line, and whether
    it is the whole sequence. ``ahead``: in a lookahead, which may end by reading the line feed."""
    out = ""
    ended = False  # a line feed may have been read: what follows is another line's
    for op, av in items:
        if ended:
            raise _Stop
        try:
            source, whole, ended = _elem(op, av, flags, ahead)
        except _Stop:
            if ahead:
                raise
            return out, False
        out += source
        if not whole:
            return out, False
    return out, True


def _whole(items: Iterable[tuple[Any, Any]], flags: int) -> str:
    source, whole = _head(items, flags, ahead=True)
    if not whole:  # pragma: no cover - with ahead, a part raises
        raise _Stop
    return source


def _elem(op: Any, av: Any, flags: int, ahead: bool) -> tuple[str, bool, bool]:
    """(source, whether it is the whole element, whether it may have read the line feed)"""
    char = None
    if op is _c.LITERAL:
        char = _char(av), av == _NL
    elif op is _c.NOT_LITERAL:
        char = f"[^{_char(av)}]", av != _NL
    elif op is _c.ANY:
        char = ".", bool(flags & re.S)
    elif op is _c.IN:
        char = _set(av)
    if char is not None:
        if char[1] and not ahead:
            raise _Stop
        return char[0], True, char[1]
    if op is _c.AT:
        if av is _c.AT_BEGINNING and flags & re.M:
            return "^", True, False
        if av is _c.AT_END and flags & re.M:
            return "$", True, False
        if av is _c.AT_END_STRING:
            return r"\Z", True, False
        if av is _c.AT_BOUNDARY:
            return r"\b", True, False
        if av is _c.AT_NON_BOUNDARY:
            return r"\B", True, False
        raise _Stop  # the text's start, or its end before a last line feed
    if op in (_c.ASSERT, _c.ASSERT_NOT):
        sign = "=" if op is _c.ASSERT else "!"
        if av[0] == -1:  # what stands before: the same at the text's start as after a line feed
            source, whole = _head(av[1], flags)
            if not whole:
                raise _Stop
            return f"(?<{sign}{source})", True, False
        return f"(?{sign}{_whole(av[1], flags)})", True, False
    if op is _c.GROUPREF:
        return f"(?P=g{av})", True, False  # its group holds no line feed: see SUBPATTERN
    if op is _c.SUBPATTERN:
        group, on, off, body = av
        inner = (flags | on) & ~off
        source, whole, ended = _group(body, inner, ahead)
        if group is not None:
            if ended:
                raise _Stop  # a reference to it would read another line
            return f"(?P<g{group}>{source})", whole, False
        marks = "".join(c for f, c in _FLAGS if on & f), "".join(c for f, c in _FLAGS if off & f)
        prefix = marks[0] + (marks[1] and "-" + marks[1])
        return f"(?{prefix}:{source})", whole, ended
    if op is _c.ATOMIC_GROUP:
        source, whole, ended = _group(av, flags, ahead)
        return f"(?>{source})", whole, ended
    if op is _c.BRANCH:
        parts = [_group(b, flags, ahead) for b in av[1]]
        source = "|".join(p[0] for p in parts)
        return f"(?:{source})", all(p[1] for p in parts), any(p[2] for p in parts)
    if op in _REPEATS:
        low, high, body = av
        try:
            source, whole, ended = _group(body, flags, ahead)
        except _Stop:
            source, whole, ended = "", False, False
        if whole and high > _LIMIT and not _blank(body):
            if low and not ahead:
                return f"(?:{source}){{{min(low, _LIMIT)}}}", False, False
            whole = False
        if not whole or (ended and high != 1):
            if ahead:
                raise _Stop
            return f"(?:{source})" if low else "", False, False
        limit = "" if high is _c.MAXREPEAT else high
        return f"(?:{source}){{{low},{limit}}}{_REPEATS[op]}", True, ended
    raise _Stop


def _blank(items: Any) -> bool:
    """Whether a repeat's body is one space or tab."""
    ((op, av), *more) = items
    chars = av if op is _c.IN else [(op, av)]
    return not more and all(o is _c.LITERAL and a in (9, 32) for o, a in chars)


def _group(items: Any, flags: int, ahead: bool) -> tuple[str, bool, bool]:
    """_head of a nested sequence, and whether it may have read the line feed at its end."""
    items = list(items)
    if not ahead:
        return *_head(items, flags), False
    out, ended = "", False
    for op, av in items:
        if ended:
            raise _Stop
        source, whole, ended = _elem(op, av, flags, True)
        if not whole:
            raise _Stop
        out += source
    return out, True, ended


def head_of(source: str, flags: int) -> str:
    """The head of the pattern ``source``; empty if it has none worth a search."""
    tree = _parser.parse(source, flags)
    flags = tree.state.flags
    head, _ = _head(tree, flags)
    marks = "".join(c for f, c in _FLAGS if flags & f)
    head = f"(?{marks}){head}" if marks else head
    # One that takes a character or two (a quote and any other) is found everywhere: no use.
    return head if _parser.parse(head).getwidth()[0] > 2 else ""
