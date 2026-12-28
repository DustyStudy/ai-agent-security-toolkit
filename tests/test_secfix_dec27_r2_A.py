"""Dec 27 review, round 2, lane A: argument checks (cost, addresses in a path, hosts by place,
scp-form remotes, connection settings) and `off` in YAML."""

from __future__ import annotations

import functools
import time

import pytest

from agentsec.sandbox import Policy, ToolGuard, argchecks
from agentsec.types import ToolCall

PROFILES = ["strict", "balanced"]
INTERNAL = "metadata.google.internal"


@functools.cache
def _guard(profile: str, tool: str, arg: str) -> ToolGuard:
    policy = {"profile": profile, "tools": {tool: {"args": {arg: {"type": "any"}}}}}
    built = Policy.from_dict(policy)
    built.rate_limit = None
    return ToolGuard(built, dlp=None)


def _codes(tool: str, arg: str, value: object) -> list[str | None]:
    call = ToolCall(tool, {arg: value})
    return [_guard(p, tool, arg).evaluate(call).reason_code for p in PROFILES]


def _refused(tool: str, arg: str, value: object) -> bool:
    return _codes(tool, arg, value) == ["arg.ssrf"] * 2


def _passes(tool: str, arg: str, value: object) -> bool:
    return _codes(tool, arg, value) == [None] * 2


# ------------------------------------------------------------------ A1: escaped braces
@pytest.mark.parametrize("unit", ["{\\", "\\{", "{\\\\", "{u\\\\}", "{a}\\"])
def test_escaped_braces_cost_linear_time(unit):
    text = (unit * 199_000)[:199_000]
    start = time.process_time()
    argchecks.bare_host_reasons(text)
    assert time.process_time() - start < 2  # 50,000 characters: 15 s before


@pytest.mark.parametrize(
    "value",
    [
        # "{u\\}" is "u\": the pattern behind it is still one.
        "{u\\\\}{@foo.local,@foo.local}host:8080/x",
        "{foo.loc\\alhost,b}:8080/x",
    ],
)
def test_a_pattern_behind_a_backslash_from_a_pattern_is_expanded(value):
    assert _refused("scan", "url", value)
