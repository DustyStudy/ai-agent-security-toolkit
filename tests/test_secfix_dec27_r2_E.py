"""Dec 27 review, round 2, lane E: ordinary answers the output guard cut, and markup and quoted text it let through."""

from __future__ import annotations

import pytest

from agentsec.middleware.validators import BlocklistLinkValidator, OutputGuard
from agentsec.sandbox.blocklist import Blocklist

OK = ["ok.com", "www.ok.com", "localhost"]
GUARDS = {
    "gateway": OutputGuard.default(allowed_hosts=OK, markdown_renderer="commonmark"),
    "library": OutputGuard.default(allowed_hosts=OK),
    "egress": OutputGuard.default(egress_allowlist=OK, markdown_renderer="commonmark"),
    "blocklist": OutputGuard(
        [BlocklistLinkValidator(Blocklist.from_entries(domains=["evil.example"]))]
    ),
}
EACH_GUARD = pytest.mark.parametrize("name", GUARDS)


# --- E2: an allowed host in inline code -----------------------------------------------------------


@EACH_GUARD
@pytest.mark.parametrize(
    "code",
    ["https://ok.com", "http://localhost", "www.ok.com", "BASE_URL=https://ok.com", "https://ok.com/"],
)
def test_an_allowed_host_in_inline_code_is_delivered(name: str, code: str) -> None:
    text = f"Set the base URL to `{code}` and retry with ``{code}``."
    assert GUARDS[name].process(text).text == text


@pytest.mark.parametrize("name", ["gateway", "library", "blocklist"])
def test_a_bare_scheme_in_inline_code_is_delivered(name: str) -> None:
    text = "The URL must start with `https://`."
    assert GUARDS[name].process(text).text == text


@EACH_GUARD
@pytest.mark.parametrize(
    "text",
    [
        "Set it to `https://evil.example`.",
        "Set it to `www.evil.example`.",
        "See https://ok.com`@evil.example now",
        "See `https://ok.com`@evil.example/p now",
        "See `https://ok.com`.evil.example/p now",
    ],
)
def test_another_host_in_or_after_inline_code_is_removed(name: str, text: str) -> None:
    result = GUARDS[name].process(text)
    assert not (result.allowed and "evil.example" in result.text)
