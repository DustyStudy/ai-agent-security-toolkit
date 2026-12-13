"""R29 [41]: IPv6 forms that embed a listed IPv4 address must hit the IPv4 entry."""

from __future__ import annotations

import ipaddress

import pytest

from agentsec.sandbox.blocklist import Blocklist
from agentsec.sandbox.policy import ArgRule
from agentsec.sandbox.validators import check_url

BL = Blocklist.from_entries(networks=["203.0.113.0/24"])
RULE = ArgRule(type="url", schemes=["https"], block_private=False)

# 203.0.113.5 = 0xcb007105
EMBEDDED = [
    "203.0.113.5",
    "::ffff:203.0.113.5",  # IPv4-mapped (already handled)
    "64:ff9b::203.0.113.5",  # NAT64 well-known prefix
    "64:ff9b::cb00:7105",  # same, hex spelling
    "64:ff9b:1::cb00:7105",  # NAT64 local-use prefix, /96 form
    "2002:cb00:7105::1",  # 6to4
    "2002:cb00:7105:ffff:ffff:ffff:ffff:ffff",  # 6to4, other host bits
    "::203.0.113.5",  # IPv4-compatible
    "::ffff:0:203.0.113.5",  # SIIT IPv4-translated
    # Teredo with the listed address as server, then as (obfuscated) client
    "2001:0:cb00:7105::1",
    "2001:0:0101:0101:0:0:34ff:8efa",  # client = ~0xcb007105
]


@pytest.mark.parametrize("ip", EMBEDDED)
def test_match_ip_unwraps_embedded_ipv4(ip):
    hits = BL.match_ip(ipaddress.ip_address(ip))
    assert hits and hits[0].entry == "203.0.113.0/24"


@pytest.mark.parametrize("ip", [a for a in EMBEDDED if ":" in a])
def test_check_url_denies_embedded_literal(ip):
    errs = check_url(f"https://[{ip}]/", RULE, blocklist=BL, resolve=False)
    assert any("blocklist" in e for e in errs), errs


def test_check_url_denies_nat64_aaaa_answer():
    errs = check_url(
        "https://evil.example/", RULE, resolver=lambda h: ["64:ff9b::cb00:7105"], blocklist=BL
    )
    assert any("blocklist" in e for e in errs), errs


@pytest.mark.parametrize(
    "ip",
    [
        "64:ff9b::198.51.100.5",
        "2002:c633:6405::1",
        "::198.51.100.5",
        "2001:db8::cb00:7105",  # not an embedding prefix: low bits are not an IPv4 address
        "2606:4700::cb00:7105",
    ],
)
def test_unlisted_or_non_embedding_forms_pass(ip):
    assert BL.match_ip(ipaddress.ip_address(ip)) == []


def test_ipv6_feed_still_matches_original_address():
    bl = Blocklist.from_entries(networks=["2002::/16"])
    assert bl.match_ip(ipaddress.ip_address("2002:cb00:7105::1"))
