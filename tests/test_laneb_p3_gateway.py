"""Lane B pass 3: gateway regressions."""

from agentsec.gateway import mcp as gwmcp
from agentsec.middleware.audit import AuditLogger, MemorySink
from agentsec.middleware.injection import InjectionScanner
from tests.test_gateway_mcp import write_config


def test_revoke_ends_mcp_sessions_in_any_letter_case(tmp_path):
    # Revoke matches a user name in any letter case (docs/GATEWAY.md), as tokens and the OIDC
    # cutoff do; MCP sessions were ended only on an exact match.
    gw = gwmcp.McpGateway(write_config(tmp_path), AuditLogger(MemorySink()), InjectionScanner())
    gw._owners["a" * 32] = ("Alice@corp.example", gw._clock())
    gw._owners["b" * 32] = ("bob@corp.example", gw._clock())
    assert gw.end_sessions("alice@CORP.example") == 1
    assert "a" * 32 in gw._ended and "b" * 32 not in gw._ended
