"""Residual risk from the 0.14.1 review that the maintainer chose to fix for 0.15.0.

4: plain syslog/HTTP SIEM targets accepted the name ``localhost``.
"""

from __future__ import annotations

import pytest

from agentsec.gateway import ConfigError
from agentsec.middleware.siem import HttpSink, SyslogSink
from tests.test_gateway import write_config


# ---------------------------------------------------------------- 4: SIEM loopback literal
@pytest.mark.parametrize(
    "make",
    [
        lambda: SyslogSink("udp://localhost:514"),
        lambda: SyslogSink("tcp://LOCALHOST:601"),
        lambda: HttpSink("http://localhost:8080/events"),
        lambda: SyslogSink("tcp://foo.localhost:601"),
    ],
)
def test_plain_siem_targets_refuse_the_name_localhost(make):
    with pytest.raises(ValueError, match="loopback IP"):
        make()


def test_plain_siem_targets_accept_loopback_ip_literals_and_tls_accepts_names():
    SyslogSink("udp://127.0.0.1:514")
    SyslogSink("tcp://[::1]:601")
    HttpSink("http://127.0.0.1:8080/events")
    SyslogSink("tls://localhost:6514")  # the certificate check covers a resolved name
    HttpSink("https://localhost/events")


def test_a_gateway_config_with_a_plain_localhost_siem_target_does_not_load(tmp_path):
    with pytest.raises(ConfigError, match="loopback IP"):
        write_config(
            tmp_path, "audit:\n  file: audit.jsonl\n  siem:\n    - url: tcp://localhost:601\n"
        )
