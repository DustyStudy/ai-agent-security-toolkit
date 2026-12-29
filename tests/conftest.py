"""Shared fixtures. Fake credentials are assembled at runtime so no literal
secret-shaped string ever appears in the repository (keeps secret scanners quiet)."""

from __future__ import annotations

import os
import zlib
from pathlib import Path

import pytest

from agentsec.sandbox import Policy

ROOT = Path(__file__).resolve().parent.parent
REDIS_TEST_TIMEOUT_S = 30.0  # the 2 s production socket timeout flaked on a loaded host
REDIS_MIN_TESTS = 27  # tests marked redis; raise it on purpose when adding some


def child_pythonpath() -> str:
    """A child process's PYTHONPATH: agentsec from this checkout's src (installed or not) and
    the checkout itself (the tests package)."""
    return os.pathsep.join(
        filter(None, (str(ROOT / "src"), str(ROOT), os.environ.get("PYTHONPATH")))
    )


def fake_aws_key() -> str:
    # Not AWS's documentation example key: DLP allows that one as a published example.
    return "AK" + "IA" + "J7Q2X5WZ3HB8LN4K"


def fake_github_token() -> str:
    return "gh" + "p_" + "a1B2c3D4e5" * 4  # 40 chars after prefix


def fake_slack_token() -> str:
    return "xo" + "xb-" + "1234567890-abcdefghij"


def fake_anthropic_key() -> str:
    return "sk-" + "ant-" + "api03-" + "x" * 30


def fake_jwt() -> str:
    return ".".join(
        ["ey" + "JhbGciOiJIUzI1NiJ9", "ey" + "JzdWIiOiIxMjM0NTY3ODkwIn0", "abcdefghijk1234"]
    )


def fake_private_key_header() -> str:
    return "-----BEGIN " + "RSA PRIVATE KEY-----"


@pytest.fixture(autouse=True)
def _agentsec_1_0_defaults(monkeypatch):
    # 1.0 defaults the suite opts out of; tests/test_secure_defaults_*.py opt back in.
    monkeypatch.setenv("AGENTSEC_AUDIT_KEY", "none")  # no key under the real home dir
    monkeypatch.setenv("AGENTSEC_ALLOW_MONITOR", "1")  # ~46 test files run monitor mode
    monkeypatch.setattr("agentsec.state.redis.TIMEOUT_S", REDIS_TEST_TIMEOUT_S)
    monkeypatch.setattr("agentsec.gateway.shared.TIMEOUT_S", REDIS_TEST_TIMEOUT_S)


def in_shard(nodeid: str, shard: str) -> bool:
    """Whether a test belongs to shard "part/parts" (0-based). It goes by the test's own name,
    so every test lands in exactly one part whatever order each part collects them in."""
    part, parts = (int(n) for n in shard.split("/"))
    if not 0 <= part < parts:
        raise ValueError(f"part {part} is not one of {parts} parts counted from 0")
    return zlib.crc32(nodeid.encode()) % parts == part


@pytest.hookimpl(tryfirst=True)  # mark before -m deselects
def pytest_collection_modifyitems(config, items):
    # A backend parameter "redis" (store fixtures, backend=) means a real server: mark it so
    # the CI redis job selects it with -m redis.
    for item in items:
        callspec = getattr(item, "callspec", None)
        if callspec is not None and "redis" in callspec.params.values():
            item.add_marker(pytest.mark.redis)
    found = sum(1 for item in items if item.get_closest_marker("redis"))
    required = os.environ.get("AGENTSEC_REQUIRE_REDIS") == "1"
    if required and config.getoption("markexpr") == "redis" and found < REDIS_MIN_TESTS:
        # A module that skips at import (a missing dependency) drops its redis tests unseen.
        raise pytest.UsageError(
            f"only {found} redis tests collected, expected at least {REDIS_MIN_TESTS}"
        )
    shard = os.environ.get("TEST_SHARD")
    if shard is not None:  # CI runs the suite in parts; an empty or bad value must not run less
        try:
            keep = [item for item in items if in_shard(item.nodeid, shard)]
        except ValueError as exc:
            raise pytest.UsageError(f"TEST_SHARD={shard!r}: {exc}") from exc
        config.hook.pytest_deselected(items=[i for i in items if not in_shard(i.nodeid, shard)])
        items[:] = keep


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    # CI's redis job: a redis test that skips, for any reason, fails instead.
    report = (yield).get_result()
    if (
        report.skipped
        and not hasattr(report, "wasxfail")
        and os.environ.get("AGENTSEC_REQUIRE_REDIS") == "1"
        and item.get_closest_marker("redis")
    ):
        report.outcome = "failed"
        report.longrepr = f"AGENTSEC_REQUIRE_REDIS=1 but this redis test skipped: {report.longrepr}"


@pytest.fixture
def sample_policy(tmp_path) -> Policy:
    root = tmp_path / "workspace"
    root.mkdir()
    return Policy.from_dict(
        {
            "tools": {
                "search_docs": {
                    "returns_untrusted": True,
                    "args": {"query": {"type": "string", "required": True, "max_length": 100}},
                },
                "read_file": {
                    "args": {"path": {"type": "path", "required": True, "roots": [str(root)]}},
                },
                "http_get": {
                    "side_effects": True,
                    "args": {
                        "url": {
                            "type": "url",
                            "required": True,
                            "hosts": ["api.example.com", "*.corp.example"],
                        }
                    },
                },
                "send_email": {
                    "side_effects": True,
                    "require_approval": True,
                    "args": {"to": {"type": "string", "pattern": r"[^@]+@corp\.example"}},
                },
                "limited": {
                    "max_calls": 2,
                    "args": {"n": {"type": "integer", "minimum": 0, "maximum": 10}},
                },
                "disabled": {"allow": False},
            },
            "max_total_calls": 50,
        }
    )
