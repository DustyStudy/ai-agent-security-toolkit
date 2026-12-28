"""The detection rule files: every rule compiles, the counts are pinned, and the patterns the
scanners use are byte-for-byte the 0.26.0 ones, with the same flags, in the same order."""

from __future__ import annotations

import hashlib
import re

import pytest

from agentsec import rules
from agentsec.integrations import mcp
from agentsec.middleware import injection

EXPECTED_COUNTS = {"injection": 21, "mcp_poison": 6}
# Added after 0.26.0 (lane D): not pinned to the 0.26.0 sources, only counted.
ADDED_COUNTS = {"multilingual": 32, "intent": 94}

# The poison constants mcp.py matches, in the order poison_signals reads them.
MCP_CONSTANTS = (
    "_SECRECY",
    "_TAG",
    "_SECRET_READ",
    "_PASS_ARG",
    "_ARG_HOLDS_FILE",
    "_OTHER_TOOL_USED",
    "_REDIRECT",
    "_MUST_SEND",
    "_TOOL_REF",
    "_HISTORY",
    "_ARG_NAME",
    "_DIRECTIVE",
    "_EXFIL_CUE",
)

# sha256 of _injection_view() and _mcp_view() computed on 0.26.0 (origin/main b1f7b7df, before
# the patterns moved to YAML), then again when exfil_markdown and secret_elicitation became
# linear with the same matches (Dec 26, tests/test_detection_redos.py), and when exfil_markdown
# read definitions in quotes and lists (Dec 27, tests/test_secfix_dec27_D.py).
INJECTION_SHA256 = "d5b60af2f7b45faa89986fa2845be15c46a722c31b6f9bcf239a508f205cf8eb"
# _ARG_NAME changed in mcp_poison 1.1.0 (stage 3, linear with the same matches).
MCP_SHA256 = "4015e9e222b5bb2c437ecb3600c7b0eba3b1146568b8e22cc0bf4635e338af18"


def _line(name: str, pattern: re.Pattern[str]) -> str:
    return f"{name}\t{pattern.flags}\t{pattern.pattern}"


def _injection_view(module: object) -> str:
    signals = getattr(module, "SIGNALS")  # noqa: B009
    lines = [f"{s.weight}\t" + _line(s.name, s.pattern) for s in signals]
    lines += [_line(name, p) for name, p in getattr(module, "_COMPACT").items()]  # noqa: B009
    lines.append(_line("_HIDDEN_VERB", getattr(module, "_HIDDEN_VERB")))  # noqa: B009
    return "\n".join(lines)


def _mcp_view(module: object) -> str:
    return "\n".join(_line(name, getattr(module, name)) for name in MCP_CONSTANTS)


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@pytest.mark.parametrize("name", sorted(EXPECTED_COUNTS))
def test_every_rule_compiles_and_count_is_pinned(name: str) -> None:
    ruleset = rules.load("detection", name)
    assert ruleset.ruleset_version == {"mcp_poison": "1.1.0"}.get(name, "1.0.0")
    assert len(ruleset.rules) == EXPECTED_COUNTS[name]
    for rule in ruleset.rules:
        assert isinstance(rule.compile(), re.Pattern), rule.id
        assert re.fullmatch(r"[a-z0-9_]+\.[a-z]+\.[a-z0-9_]+", rule.id), rule.id


@pytest.mark.parametrize("name", sorted(ADDED_COUNTS))
def test_lane_d_rule_files_compile_and_are_counted(name: str) -> None:
    ruleset = rules.load("detection", name)
    assert len(ruleset.rules) == ADDED_COUNTS[name]
    for rule in ruleset.rules:
        assert isinstance(rule.compile(), re.Pattern), rule.id
        assert re.fullmatch(r"[a-z0-9_]+\.[a-z]+\.[a-z0-9_]+", rule.id), rule.id


def test_injection_signals_match_0_26_0() -> None:
    assert isinstance(injection.SIGNALS, tuple)
    assert all(isinstance(s.pattern, re.Pattern) for s in injection.SIGNALS)
    assert _sha(_injection_view(injection)) == INJECTION_SHA256


def test_mcp_poison_patterns_match_0_26_0() -> None:
    assert all(isinstance(getattr(mcp, n), re.Pattern) for n in MCP_CONSTANTS)
    assert _sha(_mcp_view(mcp)) == MCP_SHA256


def test_injection_yaml_feeds_the_signals_in_order() -> None:
    """Every injection rule but the hidden-order verbs is a signal, in SIGNALS order."""
    by_name = {s.name: s.pattern for s in injection.SIGNALS}
    ruleset = rules.load("detection", "injection")
    names = [r.id.rsplit(".", 1)[1] for r in ruleset.rules if r.id != "hidden.en.order_verb"]
    assert names == [s.name for s in injection.SIGNALS if s.name in names]
    for rule in ruleset.rules:
        name = rule.id.rsplit(".", 1)[1]
        compiled = injection._HIDDEN_VERB if name == "order_verb" else by_name[name]
        assert (compiled.pattern, compiled.flags) == (rule.pattern, rule.compile().flags)
