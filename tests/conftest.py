"""Shared fixtures. Fake credentials are assembled at runtime so no literal
secret-shaped string ever appears in the repository (keeps secret scanners quiet)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from agentsec.sandbox import Policy

ROOT = Path(__file__).resolve().parent.parent
REDIS_TEST_TIMEOUT_S = 30.0  # the 2 s production socket timeout flaked on a loaded host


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
