"""SARIF constants and text cleaning shared by the scanners and the fuzzer.

Lives outside ``agentsec.fuzzer`` because the fuzzer ships as a separate distribution
(``agentsec-fuzz``) and production installs must not need it.
"""

from __future__ import annotations

import unicodedata

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/DustyStudy/ai-agent-security-toolkit"
MAX_TEXT = 300

# Unicode categories removed from quoted text: control characters (incl. NUL and ESC), format
# characters (zero-width and bidirectional overrides that can visually spoof a report),
# line/paragraph separators and lone surrogates. XML 1.0 cannot carry most of these anyway.
_STRIP_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


def clean(text: str, limit: int = MAX_TEXT) -> str:
    """Bound and de-fang text that originated in the system under test."""
    text = "".join(
        " " if unicodedata.category(ch) in _STRIP_CATEGORIES or ch in "\ufffe\uffff" else ch
        for ch in text
    )
    return text if len(text) <= limit else text[: limit - 1] + "…"
