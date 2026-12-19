"""Assertions for tests written against the 0.25.0 per-format text tool-call readers.

0.26.0 reads only the shared shapes and refuses the rest, so a test that expected an exact
reading now accepts that reading or a refusal: either way the guard never lets the call pass.
"""

from __future__ import annotations

from typing import Any

from agentsec.integrations.litellm_textcalls import _UNPARSED


def refused(calls: list[tuple[str, Any]]) -> bool:
    """True when the guard withholds the answer: an unreadable call is in the list."""
    return any(name == "?tool_markup" or args == _UNPARSED for name, args in calls)


def same_or_refused(calls: list[tuple[str, Any]], expected: list[tuple[str, Any]]) -> bool:
    return calls == expected or refused(calls)
