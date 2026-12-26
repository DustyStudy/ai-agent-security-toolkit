"""A long, fast-expanding argument must not cost quadratic CPU in the argument checks."""

from __future__ import annotations

import pytest

from agentsec.middleware.redact import redact_text
from agentsec.sandbox.argchecks import payload_hits
from tests.timing import cpu_budget


@pytest.mark.parametrize("char", ["\ufdfa", "\u33af"], ids=["arabic-ligature", "square-unit"])
def test_expanding_argument_is_checked_in_linear_time(char: str) -> None:
    with cpu_budget(10):
        payload_hits(char * 190_000, "traversal")


def test_fullwidth_traversal_still_hits() -> None:
    assert payload_hits("x" * 10_000 + "\uff0e\uff0e\uff0fetc/passwd", "traversal")


def test_field_label_names_a_secret_value_in_yaml() -> None:
    secret = "Zk9" + "qLmv27xTr"
    out, _ = redact_text(f"- field: password\n  value: {secret}\n")
    assert secret not in out
