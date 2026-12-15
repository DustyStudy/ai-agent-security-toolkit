"""Regressions for the lane-A redaction review: a quadratic htpasswd flag run, escaped-newline
base64 PEMs, Oracle/net use/code/stdin password forms, unquoted JWK members and percent-escaped
tokens."""

from __future__ import annotations

import base64
import json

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


# --- R2: base64 PEM private key wrapped with escaped newlines -------------------------------


def _b64_pem(label: str) -> str:
    body = base64.b64encode(bytes(range(256)) * 3).decode()
    lines = "\n".join(body[i : i + 64] for i in range(0, len(body), 64))
    pem = "-----BEGIN " + label + "-----\n" + lines + "\n-----END " + label + "-----\n"
    return base64.encodebytes(pem.encode()).decode()


_PK = "RSA PRIV" + "ATE KEY"


@pytest.mark.parametrize(
    "wrap",
    [
        lambda enc: json.dumps({"stdout": enc}),
        lambda enc: repr(enc.encode()),
        lambda enc: json.dumps({"stdout": enc.replace("\n", "\r\n")}),
        lambda enc: json.dumps({"stdout": enc.rstrip("\n")}),
        lambda enc: json.dumps({"stdout": "key follows\n" + enc}),
    ],
)
def test_b64_pem_with_escaped_newlines(wrap) -> None:  # type: ignore[no-untyped-def]
    enc = _b64_pem(_PK)
    out = _red(wrap(enc))
    for line in enc.splitlines()[1:-1]:
        assert line not in out, out


def test_b64_certificate_with_escaped_newlines_stays() -> None:
    enc = _b64_pem("CERTIFICATE")
    out = _red(json.dumps({"stdout": enc}))
    assert enc.splitlines()[5] in out


@pytest.mark.parametrize("unit", ["\\nQUFB", "LS0tLS1CRUdJTiBDRVJU\\n", "\\r\\nQUFB="])
def test_b64_pem_escaped_runs_stay_linear(unit: str) -> None:
    with cpu_budget(2):
        redact_text((unit * (200_000 // len(unit) + 1))[:200_000])
