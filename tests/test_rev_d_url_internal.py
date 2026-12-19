"""Lane D review: a url argument with resolve_dns: false still refuses internal names and IP
literals, which reach metadata and private services without any DNS answer to check."""

from __future__ import annotations

import pytest

from agentsec.sandbox.policy import ArgRule
from agentsec.sandbox.validators import check_url


def _no_dns(host: str) -> list[str]:
    raise AssertionError(f"resolved {host}")


@pytest.mark.parametrize(
    "host",
    [
        "metadata.google.internal",
        "METADATA.GOOGLE.INTERNAL.",
        "metadata",
        "instance-data",
        "ip-10-0-0-1.ec2.internal",
        "printer.local",
        "nas.home.arpa",
        "localhost",
        "api.localhost",
        "169.254.169.254",
        "[::1]",
        "10.0.0.1",
    ],
)
def test_internal_hosts_refused_without_dns(host: str) -> None:
    assert check_url(f"http://{host}/x", ArgRule(type="url", resolve_dns=False), resolver=_no_dns)


@pytest.mark.parametrize("host", ["example.com", "internal.example.com", "localhost.example.com"])
def test_public_names_pass_without_dns(host: str) -> None:
    assert (
        check_url(f"https://{host}/", ArgRule(type="url", resolve_dns=False), resolver=_no_dns)
        == []
    )
