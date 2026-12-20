"""A literal prefilter for compiled rules: skip a regex whose required words are not in the text.

Most scans match nothing, and a case-insensitive alternation costs about 40 ns per character
whether it matches or not. A required literal is found with ``str.__contains__`` (memchr
speed, about 1 us per KB). :func:`literals` reads a pattern's parse tree and returns words of
which at least one must occur in any match (the alternatives of a branch, or the most selective
literal run of a sequence); :class:`Gated` checks those on the lower-cased text first and runs
the regex only when one is there. A pattern with no usable literal (a character class first,
say) is never skipped. Skipping never changes a result: the gate is a necessary condition.

Lower-casing (:func:`fold`): both sides are lowered with ``str.lower()``, with "i" + U+0307
(what ``"\\u0130".lower()`` gives) mapped back to "i", so the one character whose full
lower-casing is longer than the simple mapping the regex engine uses cannot hide a word. The
engine's other case equivalences (``re._casefix._EXTRA_CASES``: dotless i, long s, final sigma,
the Cyrillic Extended-C letters U+1C80-1C88 that match "в", "о", "т" and so on) are then folded
to one letter per class, on the text and on the words alike, so no IGNORECASE match is skipped.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from typing import Any

try:  # Python 3.11+
    import re._constants as _c
    import re._parser as _p
except ImportError:  # pragma: no cover
    _p = _c = None

_MIN = 3  # shorter ASCII words are in nearly every text; two CJK characters are a real word
_RARE = frozenset("@~/\\$#")  # one of these is a usable word alone: rare in prose
_last: tuple[str, str] = ("", "")


def _extra_cases() -> tuple[dict[int, str], re.Pattern[str] | None]:
    """A translate table taking every letter the regex engine's IGNORECASE equates beyond
    ``lower()`` to one letter of its class (the class's ``upper().lower()``, where that is in
    it), and a pattern that finds a letter the table changes."""
    try:
        from re._casefix import _EXTRA_CASES as extra
    except ImportError:  # pragma: no cover
        return {}, None
    table: dict[int, str] = {}
    for k, v in extra.items():
        cls = sorted(map(chr, (k, *v)))
        rep = next((u for c in cls if (u := c.upper().lower()) in cls), cls[0])
        table.update((ord(c), rep) for c in cls if c != rep)
    chars = "".join(map(chr, table))
    return table, re.compile(f"[{re.escape(chars)}]") if chars else None


_FOLD, _ODD = _extra_cases()


def fold(text: str) -> str:
    """``text`` as the gate compares it: lower-cased, with the regex engine's extra case
    equivalences folded to one letter of each class."""
    low = text.lower()
    if "\u0307" in low:
        low = low.replace("i\u0307", "i")
    if _ODD is not None and _ODD.search(low):
        low = low.translate(_FOLD)
    return low


def lower(text: str) -> str:
    """:func:`fold` of ``text``, cached for the text it was last called with (a scan asks about
    the same string for every rule)."""
    global _last
    cached = _last
    if cached[0] is text:
        return cached[1]
    low = fold(text)
    _last = (text, low)
    return low


def _usable(word: str) -> bool:
    return len(word) >= (_MIN if word.isascii() else 2) or any(c in _RARE for c in word)


def _best(options: list[list[str]]) -> list[str] | None:
    """The cheapest selective required literal set: words of five letters or more first (short
    ones are in a lot of prose), then the fewest words (each is a scan of the text), then the
    longest shortest word."""
    good = [o for o in options if o and all(_usable(w) for w in o)]
    return (
        max(good, key=lambda o: (min(map(len, o)) >= 5, -len(o), min(map(len, o))))
        if good
        else None
    )


def _required(parsed: Any) -> list[str] | None:
    """Words of which one occurs in every match of ``parsed``; None if none can be named."""
    options: list[list[str]] = []
    run: list[str] = []

    def flush() -> None:
        if run:
            options.append(["".join(run)])
            run.clear()

    for op, av in parsed:
        if op is _c.LITERAL:
            run.append(fold(chr(av)))
            continue
        flush()
        if op is _c.SUBPATTERN:
            sub = _required(av[3])
            if sub:
                options.append(sub)
        elif op is _c.BRANCH:
            alts = [_required(b) for b in av[1]]
            if all(alts):
                options.append([w for a in alts for w in a or ()])
        elif op in (_c.MAX_REPEAT, _c.MIN_REPEAT, _c.POSSESSIVE_REPEAT) and av[0] >= 1:
            sub = _required(av[2])
            if sub:
                options.append(sub)
    flush()
    return _best(options)


def _minimal(words: Iterable[str]) -> tuple[str, ...]:
    """``words`` without those that contain another of them: a text with "email" has "mail", so
    "any of mail, email" is "mail", and one fewer scan of the text."""
    ws = list(dict.fromkeys(words))
    return tuple(w for w in ws if not any(o != w and o in w for o in ws))


def literals(pattern: re.Pattern[str]) -> tuple[str, ...] | None:
    """Words of which one occurs, lower-cased, in every text ``pattern`` matches; None if the
    pattern has no such set (or this Python does not expose its parse tree)."""
    if _p is None:
        return None
    try:
        found = _required(_p.parse(pattern.pattern, pattern.flags))
    except Exception:  # noqa: BLE001  a gate is an optimisation: no gate, not an error
        return None
    return _minimal(found) if found else None


def union(gated: Iterable[Gated]) -> tuple[str, ...] | None:
    """The words of which one occurs in every match of any of ``gated``; None if one of
    them has no gate (then nothing can be ruled out))."""
    out: dict[str, None] = {}
    for g in gated:
        if g.words is None or g._needs is not None:
            return None
        out.update(dict.fromkeys(g.words))
    return _minimal(out)


class Gated:
    """A compiled pattern behind its literal gate; same ``search``/``finditer`` as the regex."""

    def __init__(self, pattern: re.Pattern[str], needs: re.Pattern[str] | None = None) -> None:
        self._p = pattern
        self._needs = needs  # a cheap regex a match also needs (digits around a dot, say)
        self._memo: tuple[str, list[re.Match[str]]] = ("", [])
        self.pattern = pattern.pattern
        self.flags = pattern.flags
        self.words = literals(pattern)
        self.raw_search = pattern.search  # past the gate, for a caller that checked it itself

    def _open(self, text: str) -> bool:
        if self.words is not None:
            low = lower(text)
            if not any(map(low.__contains__, self.words)):
                return False
        return self._needs is None or self._needs.search(text) is not None

    def search(self, text: str, *args: int) -> re.Match[str] | None:
        words = self.words
        if words is not None and not any(map(lower(text).__contains__, words)):
            return None
        if self._needs is not None and self._needs.search(text) is None:
            return None
        return self._p.search(text, *args)

    def match(self, text: str, *args: int) -> re.Match[str] | None:
        return self._p.match(text, *args)

    def finditer(self, text: str, *args: int) -> Iterator[re.Match[str]]:
        if args:
            return self._p.finditer(text, *args) if self._open(text) else iter(())
        memo = self._memo  # two matchers read the same destinations of one text
        if memo[0] is not text:
            memo = (text, list(self._p.finditer(text)) if self._open(text) else [])
            self._memo = memo
        return iter(memo[1])
