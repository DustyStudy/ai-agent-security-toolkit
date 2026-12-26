"""HTML tag tokenizing: attributes and event handlers, read as the HTML tokenizer does."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator


def _html_attrs(text: str) -> Iterator[tuple[str, str, str]]:
    """(tag, attribute, value) for each attribute with a value; names lowercased.

    Tokenised as _InTagEventHandler does, in its comment-aware, comment-blind, no-"<" and
    every-"<" passes: a quote opens a value only right after "=", so
    the stray quote in ``<img alt=a"b src=//x>`` does not hide src, a fake tag's quote
    inside a comment does not swallow the real tag after "-->", and neither does a
    markdown non-tag's quoted value. Extra hits from any pass fail closed."""
    for tag, attrs in _html_tags(text):
        for name, value in attrs:
            yield tag, name, value


def _html_tags(text: str) -> Iterator[tuple[str, list[tuple[str, str]]]]:
    """(tag, [(attribute, value), ...]) per tag, tokenised as _html_attrs."""
    h = _InTagEventHandler
    for start, end in dict.fromkeys(h._tags(text)):
        tag = text[start:end]
        if tag[1] in "!?/":
            continue  # a comment
        name = re.match(r"<[^\t\n\f\r />]*", tag)[0]  # type: ignore[index]
        attrs = [
            (m[1].lower(), v)
            for m in h._ATTR.finditer(tag, len(name))
            if (v := m[3] or m[4] or m[5])
        ]
        yield name[1:].lower(), attrs


html_tags = _html_tags


class _InTagEventHandler:
    """Any on* attribute inside a tag, with the ``search``/``sub`` shape of a pattern.

    A deny-list of handler names always misses some (onbegin, onpageshow, ...), and
    requiring a tag keeps prose and code like "one = 1" from matching. Tags are tokenised
    as the HTML tokenizer does: a quote opens a value only right after "=", so
    ``<img title=">" onerror=...>`` is one tag and ``title="online=true"`` is not a handler,
    while the stray quote in ``src=x' onerror=...`` is part of an unquoted value. One regex
    doing all of it retries from every "<" and is quadratic; finding tags first
    (non-overlapping) and then attributes inside each keeps it linear.
    """

    # An attribute name runs to whitespace, "/", ">" or "="; quotes are ordinary characters.
    # Only HTML whitespace (tab, LF, FF, CR, space) separates: "\xa0" or "\x0b" is part of a
    # name or unquoted value to a browser, so a quote after it does not open a quoted value.
    _ATTR_SRC = r"""([^\t\n\f\r />][^\t\n\f\r />=]*)(?:([\t\n\f\r ]*=)[\t\n\f\r ]*(?:"([^"]*)"|'([^']*)'|([^\t\n\f\r >]*)))?"""
    # Comments and bogus comments ("<!x", "<?", "</ ") are consumed before tags, as the
    # tokenizer does, so a fake tag's quote inside one cannot swallow the real tag after
    # "-->". An unclosed comment runs to the end of the text, as in a browser. "<!--" is not
    # a comment inside title/style/textarea/... or in markdown (unclosed or invalid inline
    # comments render as text), so a second, comment-blind pass runs too: fail closed.
    _COMMENT = r"<!--(?:-?>|[\s\S]*?--!?>|[\s\S]*)|<(?:![^>]*|\?[^>]*|/(?![a-z])[^>]*)>?|"
    _BLIND = re.compile(r"<[a-z][^\t\n\f\r />]*(?:[\t\n\f\r /]+|" + _ATTR_SRC + ")*", re.IGNORECASE)
    _TAG = re.compile(_COMMENT + _BLIND.pattern, re.IGNORECASE)
    # Markdown prints a construct with an invalid tag or attribute name, a code span or a
    # blank line as text, so a tag inside its quoted "value" is live HTML. A third pass reads
    # browser names but no "<" anywhere, so every tag start is read (a"b is a name to a browser,
    # as in an HTML block). A fourth reads a tag at every "<" with quoted values that may hold
    # "<", as markdown does. Like a markdown tag it has no "<" or quote outside a quoted value,
    # so its tags overlap only through quoted values and the reads stay linear ("<a<a<a...").
    _NO_LT = re.compile(_BLIND.pattern.replace("[^", "[^<"), re.IGNORECASE)
    _PASSES = (_TAG, _BLIND, _NO_LT)
    _AT_EVERY_LT = re.compile(
        "(?=(" + _BLIND.pattern.replace("[^\\t", "[^<\"'\\t") + "))", re.IGNORECASE
    )
    _ATTR = re.compile(_ATTR_SRC)
    _HANDLER = re.compile(r"on[a-z]+", re.IGNORECASE)

    @classmethod
    def _spans(cls, tag: str) -> list[tuple[int, int]]:
        if tag[1] in "!?/":
            return []  # a comment: nothing in it is an element
        start = re.match(r"<[^\t\n\f\r />]*", tag).end()  # type: ignore[union-attr]
        return [
            (m.start(1), m.end(2))
            for m in cls._ATTR.finditer(tag, start)
            if m[2] and cls._HANDLER.fullmatch(m[1])
        ]

    @classmethod
    def _tags(cls, text: str) -> Iterator[tuple[int, int]]:
        """(start, end) of each tag every pass reads; the fourth pass's tags overlap."""
        yield from (m.span() for p in cls._PASSES for m in p.finditer(text))
        yield from (m.span(1) for m in cls._AT_EVERY_LT.finditer(text))

    @staticmethod
    def _cut(text: str, spans: Iterable[tuple[int, int]], repl: str) -> str:
        """``text`` with each span (sorted; overlapping ones merge) replaced by ``repl``."""
        parts: list[str] = []
        cursor = 0
        for start, end in spans:  # one join: no copy of the text per span
            if start >= cursor:
                parts += (text[cursor:start], repl)
            cursor = max(cursor, end)
        return "".join(parts) + text[cursor:]

    def search(self, text: str) -> bool:
        return any(self._spans(text[start:end]) for start, end in self._tags(text))

    def sub(self, repl: str, text: str) -> str:
        for p in self._PASSES:
            text = p.sub(lambda m: self._cut(m[0], self._spans(m[0]), repl), text)
        # The fourth pass's tags overlap: cut the union of their handlers at once.
        tags = [m.span(1) for m in self._AT_EVERY_LT.finditer(text)]
        spans = {(s + a, s + b) for s, e in tags for a, b in self._spans(text[s:e])}
        return self._cut(text, sorted(spans), repl)


_ANY_TAG = re.compile("</?" + _InTagEventHandler._BLIND.pattern[1:], re.IGNORECASE)
_ANY_TAG_AT_EVERY_LT = re.compile(
    "(?=(</?" + _InTagEventHandler._BLIND.pattern[1:].replace("[^\\t", "[^<\"'\\t") + "))",
    re.IGNORECASE,
)


def _closed_tags(text: str) -> dict[int, int]:
    """Start -> end of each start or end tag as a browser reads it, "<" and ">" allowed in
    quoted values; and at every "<", as _InTagEventHandler's fourth pass (linear for the same
    reason), so a fake tag before it hides none."""
    spans = [m.span(1) for m in _ANY_TAG_AT_EVERY_LT.finditer(text)]
    spans += [m.span() for m in _ANY_TAG.finditer(text)]  # last: the browser's reading wins
    return {start: end + 1 for start, end in spans if text.startswith(">", end)}


class _InTagFormAttribute(_InTagEventHandler):
    """``form=`` (an input or button outside any form joins one on the page by its id) and the
    ``formaction``/``formmethod``/... overrides, inside a tag, read as the event handlers are."""

    _HANDLER = re.compile(r"form(?:action|method|enctype|target)?", re.IGNORECASE)
