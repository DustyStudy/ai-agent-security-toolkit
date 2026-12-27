"""Time detection patterns on inputs built from their own parse trees.

For every unbounded (or long) repeat in a pattern, the probe writes the shortest text that
leads up to it, then the repeat's body over and over, then a character that makes the rest
fail. A pattern that splits such a run in more than one way ("\\s+(?:x)?\\s*") or reads it again
from every start is slow on one of these texts.

Run as a script it prints one JSON line per slow pattern and "DONE" at the end. A pattern can
hang for good, so callers run it in a subprocess with a timeout; the last "AT" line names it.
"""

from __future__ import annotations

import json
import re
import re._constants as c
import re._parser as p
import sys
import time
from collections.abc import Callable, Iterator

SMALL, MIDDLE, LARGE = 44, 1_500, 20_000
_REPS = " \na1_-./\\<[(\"'=:*#&!\u4e2d"
_REPEATS = (c.MAX_REPEAT, c.MIN_REPEAT, c.POSSESSIVE_REPEAT)
_LONG = 64  # a repeat bounded below this costs a constant factor, not a power
_CAP = 14  # variants kept per item


def _sub(op, av):
    """The item lists inside a group-like item, or None."""
    if op is c.SUBPATTERN:
        return [av[3]]
    if op is c.ATOMIC_GROUP:
        return [av]
    if op is c.BRANCH:
        return av[1]
    if op in _REPEATS:
        return [av[2]]
    return None


def _members(op, av, flags: int, near: str) -> list[str]:
    """Characters a one-character item matches: first those of the items around it, then a
    spread of kinds (blank, letter, digit, mark, CJK), then the class's own literals."""
    if op is c.LITERAL:
        return [chr(av)]
    if op is c.NOT_LITERAL:
        return [ch for ch in near + _REPS if ord(ch) != av]
    if op is c.ANY:
        return list(near + _REPS)
    if op is not c.IN:
        return []
    own = [chr(v) for o, v in av if o is c.LITERAL]
    own += [chr(v[0]) for o, v in av if o is c.RANGE]
    one = _class(av, flags)
    return [ch for ch in dict.fromkeys(near + _REPS + "".join(own[:6])) if one(ch)]


def _class(av, flags: int) -> Callable[[str], bool]:
    kinds = {
        c.CATEGORY_DIGIT: str.isdigit,
        c.CATEGORY_NOT_DIGIT: lambda ch: not ch.isdigit(),
        c.CATEGORY_SPACE: str.isspace,
        c.CATEGORY_NOT_SPACE: lambda ch: not ch.isspace(),
        c.CATEGORY_WORD: lambda ch: ch.isalnum() or ch == "_",
        c.CATEGORY_NOT_WORD: lambda ch: not (ch.isalnum() or ch == "_"),
    }
    negate = bool(av) and av[0][0] is c.NEGATE

    def has(ch: str) -> bool:
        cases = {ch, ch.lower(), ch.upper()} if flags & re.IGNORECASE else {ch}
        for op, v in av:
            if op is c.LITERAL and any(len(x) == 1 and ord(x) == v for x in cases):
                return not negate
            if op is c.RANGE and any(len(x) == 1 and v[0] <= ord(x) <= v[1] for x in cases):
                return not negate
            if op is c.CATEGORY and kinds[v](ch):
                return not negate
        return negate

    return has


def _variants(items, flags: int, near: str = "", least: bool = False) -> list[str]:
    """Texts the items match (lookarounds and anchors ignored): every item at its first choice,
    then each other choice of one item at a time. ``least``: optional items left out."""
    choices: list[list[str]] = []
    for op, av in items:
        if op in _REPEATS:
            body = _variants(av[2], flags, near, least)
            some = [v * max(av[0], 1) for v in body]
            none = [""] if av[0] == 0 else []
            choices.append((none + some if least else some + none) or [""])
        elif (subs := _sub(op, av)) is not None:
            choices.append([v for s in subs for v in _variants(s, flags, near, least)] or [""])
        elif found := _members(op, av, flags, near):
            choices.append(found)
    first = [ch[0] for ch in choices]
    out = ["".join(first)]
    for i, ch in enumerate(choices):
        for other in ch[1:_CAP]:
            out.append("".join([*first[:i], other, *first[i + 1 :]]))
    return list(dict.fromkeys(out))[: 3 * _CAP]


def _near(items, flags: int) -> str:
    """The first characters of the next few items."""
    out = ""
    for op, av in items[:3]:
        for v in _variants([(op, av)], flags)[:_CAP]:
            out += v[:1]
    return "".join(dict.fromkeys(out))[:_CAP]


def _repeats(items, flags: int, before: str = "", after=()) -> Iterator[tuple[str, list[str]]]:
    """(text that leads up to it, units of its body) of every long repeat."""
    items = list(items)
    for i, (op, av) in enumerate(items):
        rest = [*items[i + 1 :], *after]
        if op in _REPEATS and (av[1] is c.MAXREPEAT or av[1] >= _LONG):
            yield before, _variants(av[2], flags, _near(rest, flags))
        if op in (c.ASSERT, c.ASSERT_NOT):
            yield from _repeats(av[1], flags, before, rest)
        for sub in _sub(op, av) or ():
            yield from _repeats(sub, flags, before, rest)
        before += _variants([(op, av)], flags, least=True)[0] if op is not c.ASSERT_NOT else ""


def texts(pattern: re.Pattern[str], size: int) -> list[str]:
    tree = p.parse(pattern.pattern, pattern.flags)
    out: dict[str, None] = {}
    for before, units in _repeats(tree, pattern.flags):
        for unit in units:
            if not unit:
                continue
            run = unit * (size // len(unit) + 1)
            for tail in ("", "\x01", "_"):
                out[before + run[:size] + tail] = None
            both = before + unit
            out[(both * (size // len(both) + 1))[:size]] = None
            out[run[:size] + "\x01"] = None
    return list(out)


def seconds(pattern: re.Pattern[str], text: str, at_start: bool = False) -> float:
    start = time.perf_counter()
    if at_start:
        pattern.match(text)
    else:
        for _ in pattern.finditer(text):
            pass
    return time.perf_counter() - start


def slow(
    pattern: re.Pattern[str], limit: float, at_start: bool = False, large: int = LARGE
) -> tuple[int, float, str] | None:
    """(size, seconds, text) of an input that takes the pattern over ``limit`` seconds at
    ``large`` characters, or blows up at SMALL ones; None if there is none. The middle size
    picks the inputs worth reading at the large one."""
    for text in texts(pattern, SMALL):
        if seconds(pattern, text) > 0.02 and (t := seconds(pattern, text)) > 0.02:
            return len(text), t, text
    # Quadratic at the limit in ``large`` is over limit * (MIDDLE / large)^2 here; half of that,
    # since a fixed cost per start weighs more in a short text.
    floor = limit * (MIDDLE / large) ** 2 / 2
    for i, text in enumerate(texts(pattern, MIDDLE)):
        if seconds(pattern, text, at_start) > floor and seconds(pattern, text, at_start) > floor:
            text = texts(pattern, large)[i]
            if seconds(pattern, text, at_start) > limit:
                if (t := seconds(pattern, text, at_start)) > limit:
                    return len(text), t, text
    return None


# Read with match() only, where the caller already is: a search from every start would be slow.
MATCH_ONLY = {
    "injection._CODE_AFTER",
    "intent._CODE_CALL",
    "classifier._LOG_LINE",
    "validators.md_label",
    "validators.data_url",
}
# Read on a window of at most this many characters.
WINDOWED = {"injection._MASK": 2_000}


def patterns() -> dict[str, re.Pattern[str]]:
    """Every pattern the injection scanner, the intent signals, the classifier and the leak
    validators compile, and every rule in rules/detection."""
    from agentsec import rules
    from agentsec.middleware import classifier, injection, intent
    from agentsec.middleware.validators import leaks

    found: dict[str, re.Pattern[str]] = {}
    for module in (injection, intent, classifier, leaks):
        for name, value in vars(module).items():
            if isinstance(value, re.Pattern):
                found.setdefault(f"{module.__name__.rpartition('.')[2]}.{name}", value)
    for s in injection.SIGNALS:
        found[f"signal.{s.name}"] = s.pattern
    for name, value in injection._COMPACT.items():
        found[f"compact.{name}"] = value
    for name in ("injection", "multilingual", "intent", "mcp_poison", "validators"):
        for r in rules.load("detection", name).rules:
            found[f"{name}.{r.id}"] = r.compile()
    return found


def main(limit: float, which: str) -> None:
    """``which``: a pattern's name, or "i/n" for every n-th one from the i-th."""
    found = patterns()
    if which in found:
        names = [which]
    else:
        i, _, n = which.partition("/")
        names = list(found)[int(i) :: int(n)]
    for name in names:
        print("AT", name, flush=True)
        if hit := slow(found[name], limit, name in MATCH_ONLY, WINDOWED.get(name, LARGE)):
            size, took, text = hit
            row = {"name": name, "size": size, "s": round(took, 3), "text": text[:60]}
            print(json.dumps(row), flush=True)
    print("DONE", flush=True)


if __name__ == "__main__":
    main(float(sys.argv[1]), sys.argv[2])
