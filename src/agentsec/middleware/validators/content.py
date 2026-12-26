"""Active content and plain output checks: script, frames, forms, length, patterns."""

from __future__ import annotations

import re
from collections.abc import Iterable

from agentsec import rules
from agentsec.middleware.validators.base import Action, Violation
from agentsec.middleware.validators.decoding import _unescape
from agentsec.middleware.validators.markdown import _code_spans, _list_attrs, _outside_fences
from agentsec.middleware.validators.markdown import markdown_renderer as _check_renderer
from agentsec.middleware.validators.tags import _InTagEventHandler, _InTagFormAttribute

_RULES = rules.load("detection", "validators")


def _scheme(word: str) -> re.Pattern[str]:
    # Browsers drop tabs, newlines and other control characters inside a URL scheme, so
    # "java<TAB>script:" executes even though it does not contain the word "javascript".
    # A markdown destination drops a backslash escape, so "javascript\:" is the scheme too.
    gap = r"[\s\x00-\x1f]*"
    return re.compile(gap.join(word) + gap + r"\\?:", re.IGNORECASE)


# (pattern, label, also check after decoding character references)
_DANGEROUS = (
    (re.compile(r"<\s*script\b", re.IGNORECASE), "script tag", False),
    (_scheme("javascript"), "javascript: URL", True),
    (_scheme("vbscript"), "vbscript: URL", True),
    (_InTagEventHandler(), "inline event handler", False),
    (
        # Documents a browser runs script in: HTML, SVG and XML (incl. XHTML) data URLs.
        re.compile(
            r"\bdata\s*\\?:\s*(?:text\\?/html|image\\?/svg|(?:text|application)\\?/(?:[\w.+-]*\+)?xml)",
            re.IGNORECASE,
        ),
        "script-capable data: URL",
        True,
    ),
    (re.compile(r"<\s*(?:iframe|object|embed)\b", re.IGNORECASE), "embedded frame/object", False),
)


# A tag is open when its name ends at whitespace, "/" or ">" (or the text ends): "<base-button>"
# and "<metadata>" are other elements. Checked outside code spans as well as fences: these names
# are common in prose about HTML and JSX ("wrap the inputs in a `<form>`").
_END = r"(?=[\t\n\f\r />]|$)"
_DANGEROUS_OUTSIDE_CODE = (
    (
        re.compile(r"<\s*(?:frame|frameset|applet|portal)" + _END, re.IGNORECASE),
        "embedded frame/object",
        False,
    ),
    # A form posts with the reader's cookies to the page's own origin (CSRF): one click on a
    # rendered "Confirm" button, or a button that joins a form already on the page.
    (re.compile(r"<form" + _END, re.IGNORECASE), "form (CSRF)", False),
    (_InTagFormAttribute(), "form (CSRF)", False),
    # <meta http-equiv=refresh> navigates with no click; <base href> re-points every relative
    # link and script the page loads after the answer.
    (re.compile(r"<(?:meta|base|link)" + _END, re.IGNORECASE), "meta/base/link tag", False),
)


def _blank_code_spans(text: str, renderer: str = "python-markdown") -> str:
    """``text`` with inline code spans blanked (same length): a renderer shows them as text."""
    spans = _code_spans(text, renderer)
    if not spans:
        return text
    parts: list[str] = []
    cursor = 0
    for start, end in spans:
        parts += (text[cursor:start], " " * (end - start))
        cursor = end
    return "".join(parts) + text[cursor:]


# Policy names for DangerousContentValidator's action (gateway output.active_content, LiteLLM
# agentsec_active_content): what happens to script, frames, forms and similar markup in answers.
ACTIVE_CONTENT: dict[str, Action | None] = {
    "block": Action.BLOCK,
    "redact": Action.REDACT,
    "warn": Action.WARN,
    "off": None,
}

# "&" that starts a character reference (named, decimal or hex, ";" optional).
_CHAR_REF = _RULES.compile("char_ref")


class DangerousContentValidator:
    """Markup that turns into script execution if a downstream UI renders it as HTML."""

    name = "dangerous_content"

    def __init__(
        self, action: Action = Action.BLOCK, *, markdown_renderer: str = "python-markdown"
    ) -> None:
        self.action = action
        self.markdown_renderer = _check_renderer(markdown_renderer)

    # Browsers (and CommonMark link destinations) decode character references in URLs,
    # so href="&#106;avascript:..." runs script: URL schemes are also checked decoded.
    # Tags are not: "&lt;script&gt;" is displayed as text, never parsed as a tag.
    def check(self, text: str) -> list[Violation]:
        # Code in a fenced block is shown, never rendered.
        text = _outside_fences(text, self.markdown_renderer)
        decoded = _unescape(text)
        prose = _blank_code_spans(text, self.markdown_renderer)
        found = [
            label
            for pattern, label, check_decoded in _DANGEROUS
            if pattern.search(text) or (check_decoded and pattern.search(decoded))
        ] + [label for pattern, label, _ in _DANGEROUS_OUTSIDE_CODE if pattern.search(prose)]
        if self.markdown_renderer == "python-markdown" and any(
            name.startswith("on") for name, *_ in _list_attrs(prose)
        ):
            found.append("inline event handler")
        return [
            Violation(self.name, f"{label} in output", self.action)
            for label in dict.fromkeys(found)
        ]

    def sanitize(self, text: str) -> str:
        for pattern, _, _ in (*_DANGEROUS, *_DANGEROUS_OUTSIDE_CODE):
            text = pattern.sub("[removed]", text)
        decoded = _unescape(text)
        if any(check and pattern.search(decoded) for pattern, _, check in _DANGEROUS):
            # A scheme hidden in character references: escape every reference's "&" so a
            # renderer shows it literally instead of decoding it. Never return decoded text:
            # "&amp;#106;" would become "&#106;", which decodes to script on the next pass.
            text = _CHAR_REF.sub("&amp;", text)
        return text


class MaxLengthValidator:
    name = "max_length"

    def __init__(self, max_chars: int, action: Action = Action.BLOCK) -> None:
        self.max_chars = max_chars
        self.action = action

    def check(self, text: str) -> list[Violation]:
        if len(text) > self.max_chars:
            return [Violation(self.name, f"output exceeds {self.max_chars} chars", self.action)]
        return []

    def sanitize(self, text: str) -> str:
        return text[: self.max_chars]


class BlockedPatternValidator:
    """Arbitrary regex deny-list."""

    name = "blocked_pattern"

    def __init__(self, patterns: Iterable[str], action: Action = Action.BLOCK) -> None:
        self._patterns = [re.compile(p, re.IGNORECASE) for p in patterns]
        self.action = action

    def check(self, text: str) -> list[Violation]:
        return [
            Violation(self.name, f"matched {p.pattern!r}", self.action)
            for p in self._patterns
            if p.search(text)
        ]

    def sanitize(self, text: str) -> str:
        for p in self._patterns:
            text = p.sub("[removed]", text)
        return text
