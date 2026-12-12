"""Regressions for the round-23 sandbox review: IPv4 literals in the WHATWG grammar. Browsers,
undici and glibc read a bare "0x" part as 0, so "127.0x.0x.1" is loopback and "203.0x.113.7"
is 203.0.113.7; both must be judged as the address they reach, without DNS."""

from __future__ import annotations

import ipaddress
import time

import pytest

from agentsec.middleware.validators import BlocklistLinkValidator
from agentsec.sandbox.blocklist import Blocklist
from agentsec.sandbox.policy import ArgRule
from agentsec.sandbox.validators import _parse_ip_literal, check_url


def _no_dns(host: str) -> list[str]:
    raise AssertionError(f"resolved {host}")


@pytest.mark.parametrize(
    ("host", "addr"),
    [
        ("0x", "0.0.0.0"),
        ("127.0x.0x.1", "127.0.0.1"),
        ("203.0x.113.7", "203.0.113.7"),
        ("0x7f.1", "127.0.0.1"),
        ("0x7f.0.0x.0x01", "127.0.0.1"),
        ("0177.0.0.1", "127.0.0.1"),
        ("00.0.0.0", "0.0.0.0"),
        ("0x00000000000000007f000001", "127.0.0.1"),
        ("127.1", "127.0.0.1"),
        ("127.0.1", "127.0.0.1"),
        ("2130706433", "127.0.0.1"),
        ("4294967295", "255.255.255.255"),
    ],
)
def test_whatwg_ipv4_forms_parse(host: str, addr: str) -> None:
    assert _parse_ip_literal(host) == ipaddress.ip_address(addr)


@pytest.mark.parametrize(
    "host", ["4294967296", "256.0.0.0", "1.2.3.4.5", "08.0.0.1", "0xg", "1.16777216", "1.2.3.256"]
)
def test_invalid_ipv4_forms_do_not_parse(host: str) -> None:
    assert _parse_ip_literal(host) is None


@pytest.mark.parametrize("host", ["0x", "127.0x.0x.1", "0x.0x.0x.0x", "10.0x.0x.5"])
def test_empty_hex_parts_are_non_public_without_dns(host: str) -> None:
    rule = ArgRule(type="url", resolve_dns=False)
    assert check_url(f"https://{host}/", rule, resolver=_no_dns)


@pytest.mark.parametrize("host", ["1.2.3.4.5", "999.1.1.1", "a.0x", "a.08", "example.123"])
def test_host_ending_in_a_number_that_is_not_ipv4_is_refused(host: str) -> None:
    # WHATWG fetchers refuse these URLs; judging them as names would guess at another parser.
    rule = ArgRule(type="url", resolve_dns=False)
    assert check_url(f"https://{host}/", rule, resolver=_no_dns)


@pytest.mark.parametrize("resolve_dns", [True, False])
@pytest.mark.parametrize("host", ["8.8.0x.8", "8.8.8.0X", "0x.8.8.8"])
def test_bare_0x_part_is_refused_even_if_it_resolves_public(host: str, resolve_dns: bool) -> None:
    # curl and glibc inet_aton resolve these as DNS names, WHATWG reads 0x as 0: refuse both.
    rule = ArgRule(type="url", resolve_dns=resolve_dns)
    assert check_url(f"https://{host}/", rule, resolver=lambda h: ["8.8.8.8"])


def test_bare_0x_part_is_refused_without_block_private() -> None:
    rule = ArgRule(type="url", block_private=False)
    feed = Blocklist.from_entries(networks=["10.0.0.0/8"])
    assert check_url("https://8.8.0x.8/", rule, resolver=lambda h: ["10.0.0.1"], blocklist=feed)
    assert BlocklistLinkValidator(Blocklist.from_entries(domains=["evil.example"])).check(
        "[c](https://8.8.0x.8/login)"
    )


def test_ordinary_names_still_pass() -> None:
    rule = ArgRule(type="url", resolve_dns=False)
    for host in ["example.com", "0x.example", "1.example", "0xg.example.com"]:
        assert check_url(f"https://{host}/", rule, resolver=_no_dns) == [], host


@pytest.mark.parametrize(
    "text",
    [
        "![a](https://203.0x.113.7/x.png)",
        "[click](https://203.0x.113.7/login)",
        "![a](https://198.51.0x.7/x.png)",
        "[c](https://0xcb.0.0x71.7/login)",
    ],
)
def test_empty_hex_parts_match_ip_feed_in_model_links(text: str) -> None:
    feed = Blocklist.from_entries(networks=["203.0.113.0/24", "198.51.0.0/16"])
    assert BlocklistLinkValidator(feed).check(text)


def test_ipv4_parse_is_linear() -> None:
    for host in ["0x" + "0" * 200_000, "1" * 200_000, ("0x." * 70_000)[:-1], "0" * 200_000]:
        start = time.perf_counter()
        _parse_ip_literal(host)
        check_url(f"https://{host}/", ArgRule(type="url", resolve_dns=False), resolver=_no_dns)
        assert time.perf_counter() - start < 1.0
