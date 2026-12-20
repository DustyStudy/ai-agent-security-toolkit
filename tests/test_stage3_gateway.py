"""Stage 3 security review fixes: gateway group (X1, X2, A1, A3, A6, B3, B4)."""

from __future__ import annotations

import pytest

from agentsec.gateway import ConfigError, Gateway
from agentsec.middleware.audit import MemorySink
from tests.test_gateway import FakeUpstream, write_config


def test_gateway_built_in_code_refuses_header_mode_without_secret(tmp_path):
    """X1: Gateway(config) enforces check_identity like `agentsec serve`."""
    sink = MemorySink()
    with pytest.raises(ConfigError, match="header_secret"):
        Gateway(write_config(tmp_path), transport=FakeUpstream(), sink=sink)
    assert sink.records == []  # refused before anything is written


def test_gateway_opt_out_keyword_still_builds(tmp_path):
    """X1: the explicit opt-out for embedders that check the peer themselves."""
    Gateway(
        write_config(tmp_path),
        transport=FakeUpstream(),
        sink=MemorySink(),
        allow_unprotected_header_identity=True,
    )
