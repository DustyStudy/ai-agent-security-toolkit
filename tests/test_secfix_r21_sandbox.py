"""Round 21 sandbox fix: deprecated IPv6 site-local (fec0::/10) is not a public address."""

from agentsec.sandbox.policy import ArgRule
from agentsec.sandbox.validators import check_url


def test_site_local_ipv6_literal_is_refused():
    assert check_url("https://[fec0::5]/admin", ArgRule(type="url"))
    assert check_url("https://[feff::1]/", ArgRule(type="url"))  # top of fec0::/10


def test_hostname_resolving_to_site_local_ipv6_is_refused():
    errors = check_url(
        "https://intranet.attacker.example/", ArgRule(type="url"), lambda h: ["fec0::5"]
    )
    assert any("non-public" in e for e in errors)


def test_global_ipv6_still_allowed():
    assert not check_url("https://[2606:4700::1111]/", ArgRule(type="url"))
