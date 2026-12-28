"""The DLP/redaction regexes moved to rules/dlp/*.yaml are the 0.26.0 sources, unchanged."""

from __future__ import annotations

import hashlib
import re

import pytest

from agentsec import rules
from agentsec.middleware import dlp, redact

# Rule count and SHA-256 of "id<TAB>pattern<TAB>flags" lines (in file order) of the regex
# literals as they stood in 0.26.0's middleware/redact.py and middleware/dlp.py, and the version
# they are frozen at. redact 1.0.1: rest.cookie_header is gone, code builds it per quote. 1.0.2: delim_row takes
# a grid table's "+===+", and f_prefix the shell's $"...".
FROZEN = {
    "redact": ("1.0.2", 38, "471c4421b5623f0aa40911d9b21369e787c5878233266c409e771df5016bc5f0"),
    "dlp": ("1.0.0", 2, "8cedb28a0f79e7d7cbc3874855148fa5277496f4779c0735b1535f2316fb4017"),
}


def _digest(ruleset: rules.Ruleset) -> str:
    names = {getattr(re, f): f for f in ("IGNORECASE", "MULTILINE", "DOTALL", "VERBOSE")}
    blob = "\n".join(
        f"{r.id}\t{r.pattern}\t{','.join(n for v, n in names.items() if r.flags & v)}"
        for r in ruleset.rules
    )
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


@pytest.mark.parametrize("name", sorted(FROZEN))
def test_dlp_rules_compile_and_match_the_0_26_0_sources(name):
    ruleset = rules.load("dlp", name)
    version, count, digest = FROZEN[name]
    assert ruleset.ruleset_version == version
    for rule in ruleset.rules:
        rule.compile()
    assert len(ruleset.rules) == count
    assert _digest(ruleset) == digest


def test_module_constants_are_built_from_the_yaml():
    red = rules.load("dlp", "redact")
    table = {(r.pattern.pattern, r.pattern.flags) for r in redact._RULES}
    for rule in red.rules:
        if rule.id.startswith("rule."):
            assert (rule.pattern, rule.compile().flags) in table, rule.id
    assert redact._EMAIL.pattern.pattern == red.pattern("email")
    assert redact.REFERENCE.pattern == red.pattern("named.reference")
    assert redact.DELIM_ROW.pattern == red.pattern("named.delim_row")
    assert redact.PSV_HEADER_CELL.pattern == red.pattern("named.psv_header_cell")
    d = rules.load("dlp", "dlp")
    assert dlp._SCHEME_VAR.pattern == d.pattern("named.scheme_var")
    assert dlp._RANDOM_NAME.pattern == d.pattern("named.random_name")
