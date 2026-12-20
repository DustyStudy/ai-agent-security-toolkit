"""Stage 3 N-findings: monitor tenants (N2), audit downgrade (N4), state URL echo (N7) and
the chain_key one-liner (N8)."""

from __future__ import annotations

import pytest

from agentsec.state import StateError, open_store

# ------------------------------------------------------------- N7: state URL not echoed


@pytest.mark.parametrize(
    "url",
    ["redis//user:s3cret@host:6379", "user:s3cret@host", "re dis+s3cret://x", "s3cret"],
)
def test_a_bad_state_url_is_not_echoed(url: str) -> None:
    with pytest.raises(StateError) as exc:
        open_store(url, "t")
    assert "s3cret" not in str(exc.value)


def test_an_unknown_plain_scheme_is_still_named() -> None:
    with pytest.raises(StateError, match="'mongodb://'"):
        open_store("mongodb://u:p@h", "t")
