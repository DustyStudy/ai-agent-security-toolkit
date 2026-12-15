"""Regressions for the lane-A redaction review: a quadratic htpasswd flag run, escaped-newline
base64 PEMs, Oracle/net use/code/stdin password forms, unquoted JWK members and percent-escaped
tokens."""

from __future__ import annotations

import pytest

from agentsec.middleware.redact import redact_text
from tests.timing import cpu_budget

# Built at runtime so no secret-shaped literal sits in the repo.
_PW = "Zq7x" + "Wv3Lm9Rt"


def _red(text: str) -> str:
    return redact_text(text, raw=True)[0]


# --- R1: htpasswd flag run is linear -------------------------------------------------------


@pytest.mark.parametrize("flag", [" -b", " -nb"])
def test_htpasswd_flag_run_is_linear(flag: str) -> None:
    text = "htpasswd" + flag * (190_000 // len(flag))
    # The flag run alone costs ~3 s on a dev machine; the quadratic form took minutes.
    with cpu_budget(5):
        redact_text(text, raw=True)


@pytest.mark.parametrize(
    "text",
    [
        "htpasswd -b /etc/.htpasswd bob " + _PW,
        "htpasswd -nbB bob " + _PW,
        "htpasswd -cb users bob " + _PW,
        "htpasswd -c -B -b users bob " + _PW,
    ],
)
def test_htpasswd_still_redacted(text: str) -> None:
    assert _PW not in _red(text)
