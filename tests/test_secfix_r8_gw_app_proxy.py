"""Regressions for the round-8 gateway review: a "www." autolink ending in ":".

GFM drops a trailing ":" from an extended autolink, so "www.data.evil.example:" links to
http://www.data.evil.example. Every character of that host is legal in a URL scheme, so
the host-less filter (meant for "https:" or "//") must not read it as a bare scheme.
"""

from __future__ import annotations

import pytest

from agentsec.gateway.holdback import Holdback
from agentsec.middleware.validators import ExfilLinkValidator, OutputGuard

_TEXTS = [
    "see www.userdata123.evil.example: thanks",
    "see www.x.evil.example:/ thanks",
    "see WWW.x.evil.example:// thanks",
    "see [here](www.x.evil.example:) thanks",
]


@pytest.mark.parametrize("text", _TEXTS)
def test_a_www_autolink_ending_in_a_colon_is_checked(text):
    assert ExfilLinkValidator().check(text)
    result = OutputGuard.default(allowed_hosts=()).process(text)
    assert "evil.example" not in result.text


def test_host_less_links_are_still_skipped():
    assert ExfilLinkValidator().check("code fn[x](// note) and [a](https:)") == []


def test_holdback_never_releases_a_www_autolink_ending_in_a_colon():
    text = "Done. see www.evil.example:](" + " word" * 40
    held = Holdback(OutputGuard.default(), 32)
    released = "".join(held.feed(text[i : i + 5]) for i in range(0, len(text), 5))
    assert "evil.example" not in released
