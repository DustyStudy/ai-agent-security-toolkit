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


def test_check_deadline_counts_this_threads_cpu_not_wall_time():
    # Wall time let other requests' checks (GIL contention) push ordinary answers past the
    # deadline: 3 of 4 concurrent 50k-character streams cut with 503 check_timeout.
    import threading
    import time

    from agentsec.gateway.app import _CheckBudget

    budget = _CheckBudget(0.3, 0.0)
    budget.resume()
    time.sleep(0.6)  # waiting (another request holding the GIL) is not this check's CPU
    assert not budget.is_set()
    seen: list[bool] = []
    other = threading.Thread(target=lambda: seen.append(budget.is_set()))
    other.start()
    other.join()
    # Another thread cannot read this thread's CPU clock: it counts wall time, so a check
    # split across helper threads still times out.
    assert seen == [True]
    end = time.thread_time() + 0.5
    while time.thread_time() < end:
        pass
    assert budget.is_set()
    budget.pause()
    assert budget.spent >= 0.3 and budget.is_set()


def test_check_deadline_still_caps_wall_time_inside_checks():
    # A check that only waits (the GIL, a lock, a write) cannot hold its thread without end.
    import time

    from agentsec.gateway.app import WALL_FACTOR, _CheckBudget

    budget = _CheckBudget(0.1, 0.0)
    budget.resume()
    time.sleep(0.1 * WALL_FACTOR + 0.1)
    assert budget.spent == 0.0 and budget.is_set()
