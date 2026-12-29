"""Leak validators: secrets, PII, DLP policy and protected strings."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable, Iterator

from agentsec.middleware.dlp import DEFAULT_DLP, DlpPolicy
from agentsec.middleware.redact import DEFAULT_MAX_SCAN_CHARS, redact_text
from agentsec.middleware.redact import folded as _folded
from agentsec.middleware.validators.base import Action, Violation
from agentsec.middleware.validators.decoding import _string_levels
from agentsec.middleware.validators.readings import _BARE_MIN, _also_decoded, _bare
from agentsec.middleware.validators.rendering import _TABLE_BREAK


def _too_long(name: str, text: str) -> list[Violation]:
    """Fail closed past the scan limit, as DlpPolicy.scan does: a secret can sit past any cap."""
    if len(text) <= DEFAULT_MAX_SCAN_CHARS:
        return []
    message = f"output exceeds {DEFAULT_MAX_SCAN_CHARS} chars: too long to scan"
    return [Violation(name, message, Action.BLOCK, {"kind": "scan_limit", "length": len(text)})]


class SecretLeakValidator:
    """Credentials and keys in output. Redacts by default."""

    name = "secret_leak"

    def __init__(self, action: Action = Action.REDACT) -> None:
        self.action = action

    def check(self, text: str) -> list[Violation]:
        return _too_long(self.name, text) or _also_decoded(text, self._check)

    def _check(self, text: str) -> list[Violation]:
        _, findings = redact_text(
            text, include_pii=False, max_scan_chars=len(text), raw=True, escapes=False
        )
        return [Violation(self.name, f"{f.kind} detected in output", self.action) for f in findings]

    def sanitize(self, text: str) -> str:
        if _too_long(self.name, text):
            return "[REDACTED:scan_limit]"
        return redact_text(
            text, include_pii=False, max_scan_chars=len(text), raw=True, escapes=False
        )[0]


class PIIValidator:
    """US SSNs and Luhn-valid payment card numbers."""

    name = "pii"

    def __init__(self, action: Action = Action.REDACT) -> None:
        self.action = action

    def check(self, text: str) -> list[Violation]:
        return _too_long(self.name, text) or _also_decoded(text, self._check)

    def _check(self, text: str) -> list[Violation]:
        _, findings = redact_text(text, max_scan_chars=len(text), raw=True)
        return [
            Violation(self.name, f"{f.kind} detected in output", self.action)
            for f in findings
            if f.category == "pii"
        ]

    def sanitize(self, text: str) -> str:
        # Redact only PII here; secrets are handled by SecretLeakValidator.
        if _too_long(self.name, text):
            return "[REDACTED:scan_limit]"
        out: list[str] = []
        _, findings = redact_text(text, max_scan_chars=len(text), raw=True)
        cursor = 0
        for f in findings:
            if f.category != "pii":
                continue
            out.append(text[cursor : f.start])
            out.append(f"[REDACTED:{f.kind}]")
            cursor = f.end
        out.append(text[cursor:])
        return "".join(out)


_DLP_ACTIONS = {
    "monitor": Action.WARN,
    "allowed": Action.WARN,
    "redact": Action.REDACT,
    "block": Action.BLOCK,
}


class DlpValidator:
    """Credentials, non-human identities and PII under a :class:`DlpPolicy` (one pass).

    Violations keep the names of the validators this replaces (``secret_leak`` and ``pii``)
    and carry the match, without its value, in ``detail``.
    """

    name = "dlp"

    def __init__(self, policy: DlpPolicy = DEFAULT_DLP, surface: str = "output") -> None:
        self.policy = policy
        self.surface = surface

    def check(self, text: str) -> list[Violation]:
        if len(text) > DEFAULT_MAX_SCAN_CHARS:
            found = self._check(text)  # not read: a scan_limit match
            if any(v.action == Action.BLOCK for v in found):
                return found  # already withheld: decoding a megabyte costs seconds of CPU
        return _also_decoded(text, self._check)

    def _check(self, text: str) -> list[Violation]:
        result = self.policy.scan(text, self.surface)
        return [
            Violation(
                "pii" if m.category == "pii" else "secret_leak",
                f"{m.kind} detected in {self.surface}",
                _DLP_ACTIONS[m.action],
                m.audit(),
            )
            for m in result.matches
        ]

    def sanitize(self, text: str) -> str:
        return self.policy.scan(text, self.surface).text


def _continues(ch: str) -> bool:
    """A combining mark, or a Hangul vowel or final-consonant jamo: in decomposed text it
    belongs to the character (or syllable) before it."""
    return (
        bool(unicodedata.combining(ch)) or "\u1160" <= ch <= "\u11ff" or "\ud7b0" <= ch <= "\ud7ff"
    )


def _skips(ch: str, gap: bool) -> tuple[bool, bool]:
    """Whether ProtectedStringValidator ignores folded character ``ch`` (whitespace, or a mark
    on whitespace), and whether the next one follows whitespace. ``gap``: whether ``ch`` does.
    Holdback counts the window with this too, so padding the check ignores cannot fill it."""
    if ch.isspace() or (gap and _continues(ch)):
        return True, True
    return False, False


skips = _skips


def _find(haystack: str, needle: str) -> Iterator[int]:
    """Starts of ``needle`` in ``haystack`` (both from ``_norm``), except where the marks or
    jamo after a match compose (NFC) with its last character into another one: "jose" is not
    in "josé" (NFD "jose" + U+0301), nor "드" in "든". A mark with no precomposed form
    ("1" + U+0332) leaves the match: it fails closed."""
    end = len(needle)
    last = end - 1
    while last > 0 and _continues(needle[last]):
        last -= 1
    tail = needle[last:]
    whole = unicodedata.normalize("NFC", tail)
    at = haystack.find(needle)
    while at != -1:
        j = stop = at + end
        # shortcut: 32 chars of the run after a match keep this linear; a mark past them that
        # would compose leaves the match (fail closed). Raise if that ever misfires.
        while stop < len(haystack) and stop - j < 32 and _continues(haystack[stop]):
            stop += 1
        if unicodedata.normalize("NFC", tail + haystack[j:stop]).startswith(whole):
            yield at
        at = haystack.find(needle, at + 1)


# A character that _shown may drop: without one there is one reading.
_CONTROLS = re.compile(r"[\x00-\x08\x0e-\x1f\x7f-\x84\x86-\x9f]")
# What a terminal does not draw: a CSI (colours; it runs a control inside one and reads on), an
# OSC (title, hyperlink) or other control string with its end, another escape, a lone control.
# Any length, and no body reads past the next start: linear.
_STRING_BODY = r"\x18\x1a\x1b\x90\x98\x9b-\x9f]*+(?:"
_STRING_END = r"[\x18\x1a\x9c]|\x1b\\)"
_UNDRAWN = re.compile(
    r"(?:\x1b\[|\x9b(?=[0-?]))(?P<n>[0-?\x00-\x08\x0e-\x17\x19\x1c-\x1f\x7f]*+)[ -/]*+(?P<end>[@-~])"
    rf"|(?:\x1b\]|\x9d)[^\x07{_STRING_BODY}\x07|{_STRING_END}"
    rf"|(?:\x1b[P_^X]|[\x90\x98\x9e\x9f])[^{_STRING_BODY}{_STRING_END}"
    rf"|\x1b[ -/]{{0,4}}[0-~]|[\x00-\x08\x0e-\x1f\x7f-\x84\x86-\x9f]"
)
# As _UNDRAWN, with a control string also cut off by the next sequence.
_CUT_OFF = re.compile(
    _UNDRAWN.pattern.replace(_STRING_END, _STRING_END[:-1] + r"|(?=[\x1b\x90\x98\x9b\x9d-\x9f]))")
)
_STRING_START = re.compile(r"\x1b[]P_^X]|[\x90\x98\x9d-\x9f]")
_ERASES = re.compile(r"\x08|(?:\x1b\[|\x9b)[^\x1b\x9b@-~]*+D")


def _shown(text: str, undrawn: re.Pattern[str], erase: bool) -> tuple[str, list[int]]:
    """``text`` without what ``undrawn`` matches (_UNDRAWN or _CUT_OFF), as a terminal draws
    it, plus each character's index in ``text``. ``erase``: a backspace and a cursor-left
    (CSI n D) also remove the characters they step back over, which what follows overwrites
    ("sX" + BS + "k", man's bold "s" + BS + "s").

    shortcut: no other cursor movement (CR, cursor-right, addressing) is followed: text drawn
    out of order needs a screen model."""
    out: list[str] = []
    index: list[int] = []
    cursor = 0
    for m in undrawn.finditer(text):
        out += text[cursor : m.start()]
        index += range(cursor, m.start())
        cursor = m.end()
        if erase and (m[0] == "\x08" or m["end"] == "D"):
            count = re.sub(r"[^0-?]", "", m["n"] or "")
            back = int(count) if count.isdecimal() and len(count) < 7 else 1
            while back > 0 and out and out[-1] != "\n":
                out.pop()
                index.pop()
                back -= 1
    out += text[cursor:]
    index += range(cursor, len(text))
    return "".join(out), index


# What a reader skips where a quote or a hard line break goes on: the ">" markers that start a
# line ("&gt;" too), and a backslash that ends one. The second pattern also takes any other signs
# that start one (list and comment markers, a task's box), but no start of markup, and the "|"
# that ends a table row.
_INDENT = r"[^\S\r\n\u2028\u2029]*+"
_LINE_MARKS, _LIST_MARKS = (
    re.compile(
        rf"(?<![^\r\n\u2028\u2029]){_INDENT}"
        rf"(?:(?:&(?i:gt|#0*+62|#x0*+3e);?|\\?{sign}){_INDENT})++|\\(?=[\r\n]){end}"
    )
    for sign, end in (
        (">", ""),
        (
            r"(?:[^\w\s<\[`&\\]|\d{1,9}[.)](?=\s)|\[[ xX]\](?=\s))",
            rf"|\|{_INDENT}(?=[\r\n\u2028\u2029])",
        ),
    )
)


class ProtectedStringValidator:
    """Blocks output containing strings that must never leave the system.

    Register system-prompt fragments, internal hostnames, canary tokens. The match ignores
    case, whitespace, invisible characters, terminal escapes and Unicode normalization form
    (NFC or NFD, fullwidth or plain). It will not catch a model that re-encodes the secret
    (base64, ROT13, etc.); treat it as a tripwire, not a guarantee.
    """

    name = "protected_string"

    def __init__(self, protected: Iterable[str], action: Action = Action.BLOCK) -> None:
        self._protected = [p for p in protected if p]
        self.action = action

    @staticmethod
    def _norm(
        text: str, undrawn: re.Pattern[str] | None = None, erase: bool = False
    ) -> tuple[str, list[int]]:
        """``text`` folded (invisible characters dropped, fullwidth and other compatibility
        forms made plain), without whitespace, case-folded and canonically decomposed (NFD,
        combining marks in canonical order), plus, for each character, the index in ``text``
        it came from. A zero-width space, a fullwidth letter or "e" + U+0301 for U+00E9 inside
        a canary hid it from a plain comparison but not from whoever reads the output.
        ``undrawn``, ``erase``: read as a terminal draws it (see _shown)."""
        folded, origin = _folded(text)
        if undrawn is not None:
            folded, kept = _shown(folded, undrawn, erase)
            origin = kept if origin is None else [origin[i] for i in kept]
        chars: list[str] = []
        index: list[int] = []
        gap = False
        for i, ch in enumerate(folded):
            # A mark on a space is not part of the word before it; dropping it keeps
            # "canary \u0301" a match (see _find, which rejects a match whose last letter
            # the text composes into another).
            skip, gap = _skips(ch, gap)
            if skip:
                continue
            low = ch.casefold()
            if not low.isascii():
                low = unicodedata.normalize("NFD", unicodedata.normalize("NFD", ch).casefold())
            chars += low
            index += [origin[i] if origin is not None else i] * len(low)
        # Canonical ordering: a run of combining marks sorted by combining class (stable), each
        # mapped to the run's last index so a match ending inside the run covers all of it.
        run = 0
        for j in range(len(chars) + 1):
            if j < len(chars) and unicodedata.combining(chars[j]):
                continue
            if j - run > 1:
                chars[run:j] = sorted(chars[run:j], key=unicodedata.combining)
                index[run:j] = [max(index[run:j])] * (j - run)
            run = j + 1
        return "".join(chars), index

    def _found(self, text: str, protected: Iterable[str]) -> Iterator[tuple[str, int, int]]:
        """Each match in ``text`` as (protected string, start, end). A token-like string of 12
        or more letters and digits (see ``_random``) is also looked for as ``_bare`` reads it,
        on both sides: "s.k-h.t", '"sk-h" + "t..."' or a Cyrillic "а" for "a" hides it from a
        plain comparison but not from a reader. Other strings (an operator's words or names)
        only plainly: stripped, they would match across word breaks.

        Text with control characters is read twice: as written, since an escape can hold the
        string ("ESC ]8;;http://x/<canary> BEL") or swallow its first letter, and as a terminal
        shows it, since a colour code can split it. Again with what a backspace or
        cursor-left overwrites removed, and with control strings that the next sequence cuts
        off (some terminals drop their text, others draw it), if there are any."""
        protected = list(protected)
        yield from self._read(text, protected)
        if any(map(_CONTROLS.search, (text, *protected))):
            # A table break stays one here too: its NUL would fold to a blank. Same length.
            shown = text.replace(_TABLE_BREAK, "\n\uffff\n")
            yield from self._read(shown, protected, _UNDRAWN)
            if _ERASES.search(shown):
                yield from self._read(shown, protected, _UNDRAWN, True)
            if _STRING_START.search(shown):
                yield from self._read(shown, protected, _CUT_OFF)

    def _read(
        self,
        text: str,
        protected: list[str],
        undrawn: re.Pattern[str] | None = None,
        erase: bool = False,
    ) -> Iterator[tuple[str, int, int]]:
        haystack, index = self._norm(text, undrawn, erase)
        bare: tuple[str, list[int]] | None = None
        for p in protected:
            needle = self._norm(p, undrawn)[0]
            if not needle:
                continue
            for at in _find(haystack, needle):
                yield p, index[at], index[at + len(needle) - 1] + 1
            stripped = _bare(needle, [])[0]
            if len(stripped) < _BARE_MIN or not self._random(stripped):
                continue
            if bare is None:
                bare = _bare(haystack, index)
            at = bare[0].find(stripped)
            while at != -1:
                yield p, bare[1][at], bare[1][at + len(stripped) - 1] + 1
                at = bare[0].find(stripped, at + 1)

    @staticmethod
    def _random(stripped: str) -> bool:
        """Whether a protected string reads as a token (letters and digits mixed), so it is
        also matched stripped. A word-like one ("ACME-INTERNAL", "Project Nightingale") would
        match across words ("Acme internal tools", "nightingale-style")."""
        return any(c.isdigit() for c in stripped) and any(c.isalpha() for c in stripped)

    def _spans(self, text: str) -> list[tuple[int, int]]:
        return [(start, end) for _, start, end in self._found(text, self._protected)]

    def check(self, text: str) -> list[Violation]:
        found = _also_decoded(text, self._check)
        if found:
            return found
        # Any of a mark's characters may be written as a string escape (JSON's "\u003e").
        for level in (text, *_string_levels(text, lines=True)):
            seen = {level}
            for marks in (_LINE_MARKS, _LIST_MARKS):
                if (joined := marks.sub(" ", level)) not in seen:
                    if found := _also_decoded(joined, self._check):
                        return found
                    seen.add(joined)
        return []

    def _check(self, text: str) -> list[Violation]:
        return [
            Violation(self.name, "protected string present in output", self.action)
            for _ in dict.fromkeys(p for p, _, _ in self._found(text, self._protected))
        ]

    def sanitize(self, text: str) -> str:
        # check() ignores case, whitespace and invisible characters, so removal must too:
        # replacing the literal string would report "redacted" while leaving a spaced-out or
        # zero-width-split copy in the output. Overlapping matches are merged (also when the
        # overlap is a spaced-out copy across whitespace); adjacent ones stay separate.
        merged: list[list[int]] = []
        for start, end in sorted(self._spans(text)):
            if merged and start < merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], end)
            else:
                merged.append([start, end])
        out: list[str] = []
        cursor = 0
        for start, end in merged:
            out += [text[cursor:start], "[REDACTED:protected]"]
            cursor = end
        out.append(text[cursor:])
        return "".join(out)
