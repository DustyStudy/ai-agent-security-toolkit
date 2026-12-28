"""The generated prefilter table (_redact_analysis.py) matches the built-in rules, and the
first redaction in a fresh process no longer parses every rule.

Regenerate the table with `python scripts/gen_redact_analysis.py` after changing a rule."""

from __future__ import annotations

import os
import subprocess
import sys

from agentsec.middleware import _redact_analysis, redact
from tests.conftest import child_pythonpath


def test_the_table_matches_the_rules():
    computed = {redact.analysis_key(*k): v for k, v in redact.computed_builtin_analysis().items()}
    stale = sorted(set(_redact_analysis.ANALYSIS) - set(computed))
    missing = sorted(set(computed) - set(_redact_analysis.ANALYSIS))
    wrong = sorted(
        k
        for k in computed
        if k in _redact_analysis.ANALYSIS and _redact_analysis.ANALYSIS[k] != computed[k]
    )
    assert not (stale or missing or wrong), (
        f"{len(missing)} missing, {len(stale)} stale, {len(wrong)} wrong: "
        "run `python scripts/gen_redact_analysis.py`"
    )


def test_the_table_holds_every_rules_head():
    heads, of = redact.computed_heads()
    places = {redact.analysis_key(*k): at for k, at in of.items()}
    again = "run `python scripts/gen_redact_analysis.py`"
    assert _redact_analysis.HEAD_OF == places, again
    # Another version's parser may write the same head in another way.
    if sys.version_info[:2] == (3, 12):
        assert _redact_analysis.HEADS == tuple(heads), again


def test_the_runtime_analysis_reads_the_table():
    redact._builtin_analysis.cache_clear()
    try:
        for pattern, key in redact._builtin_keys():
            assert (
                redact._builtin_analysis()[pattern]
                == _redact_analysis.ANALYSIS[redact.analysis_key(*key)]
            )
    finally:
        redact._builtin_analysis.cache_clear()


def test_an_edited_rule_misses_the_table_and_is_analysed():
    assert redact.analysis_key("x(?#edited)", 0) not in _redact_analysis.ANALYSIS


FIRST_CALL = """
import time
from agentsec.middleware.audit import AuditLogger, MemorySink
log = AuditLogger(MemorySink())
t = time.process_time()
log.log("tool_decision", text="a short audit text of more than 24 characters")
print(time.process_time() - t)
"""


def test_the_first_audit_record_in_a_fresh_process_is_fast():
    # Was about 0.4 s of CPU (5.8 s wall on a loaded CI runner): the first scan parsed every
    # rule. Now about 0.02 s. CPU time of this process only, so other load does not count.
    env = {**os.environ, "PYTHONPATH": child_pythonpath()}
    out = subprocess.run(
        [sys.executable, "-c", FIRST_CALL],
        capture_output=True,
        text=True,
        check=True,
        env=env,
        timeout=120,
    ).stdout
    assert float(out.strip()) < 0.15, out
