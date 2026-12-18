"""Dec 18 Lane A pass 1: bare vendor tokens, PEM header variants, CEF hash order, UDP cut,
non-ASCII checkpoint hash."""

from __future__ import annotations

import socket
import time

import pytest

from agentsec.middleware import redact
from agentsec.middleware.audit import verify_records
from agentsec.middleware.cef import format_cef
from agentsec.middleware.redact import find_sensitive, redact_text
from agentsec.middleware.siem import MAX_UDP_BYTES, SyslogSink

_H = "0123456789abcdef"
_M = "aB3xQ9"  # mixed alphanumerics

# Fake tokens, assembled from pieces so secret scanners do not flag this file.
TOKENS = {
    "vault_service": "hv" + "s.CAESI" + "Jx" * 40,
    "vault_batch": "hv" + "b.AAAAAQ" + "Kx" * 40,
    "stripe_webhook": "wh" + "sec_" + _M * 6,
    "pulumi": "pu" + "l-" + (_H * 3)[:40],
    "doppler": "dp" + ".pt." + _M * 8,
    "linear": "lin" + "_api_" + _M * 7,
    "supabase_mgmt": "sb" + "p_" + (_H * 3)[:40],
    "supabase_secret": "sb" + "_secret_" + _M * 5,
    "hf_org": "api" + "_org_" + _M * 6,
    "atlassian": "ATA" + "TT3x" + "FfGF0" + "aB3_-" * 20,
    "figma": "fig" + "d_" + "aB3_-" * 9,
    "grafana_sa": "gl" + "sa_" + _M * 6 + "_" + _H[:8],
    "new_relic": "NR" + "AK-" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0",
    "heroku": "HR" + "KU-" + "aB3_-" * 12,
    "okta": "SS" + "WS 00" + _M * 7,
    "gitlab_ci_build": "gl" + "cbt-" + "2_" + _M * 4,
    "gitlab_oauth": "gl" + "oas-" + _H * 4,
    "gitlab_trigger": "gl" + "ptt-" + (_H * 3)[:40],
}

CONTEXTS = ("vault login {t}", "Ready! Your webhook signing secret is {t} (^C to quit)",
            "echo {t} | tool login", "{t}", "got '{t}'.")


@pytest.mark.parametrize("name", sorted(TOKENS))
@pytest.mark.parametrize("ctx", CONTEXTS)
def test_bare_vendor_token_is_redacted(name: str, ctx: str) -> None:
    token = TOKENS[name]
    out = redact_text(ctx.format(t=token), raw=True)[0]
    assert token not in out
    # The body must not survive in part either.
    assert token[-12:] not in out


def _pem(begin: str, label: str) -> tuple[str, str]:
    body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" * 4
    return f"-----{begin}{label}-----\n{body}\n-----END PRIVATE KEY-----\n", body


@pytest.mark.parametrize(
    "begin,label",
    [
        ("BEG" + "IN ", "PRIV" + "ATE KEY"),
        ("beg" + "in ", "priv" + "ate key"),
        ("BEG" + "IN\t", "PRIV" + "ATE KEY"),
        ("BEG" + "IN  ", "RSA  PRIV" + "ATE  KEY"),
        ("Beg" + "in ", "Encrypted Priv" + "ate Key"),
    ],
)
def test_pem_header_any_case_and_spacing(begin: str, label: str) -> None:
    text, body = _pem(begin, label)
    assert body not in redact_text(text, raw=True)[0]


@pytest.mark.parametrize(
    "text",
    [
        "pull-request 0123456789abcdef0123456789abcdef01234567",  # not pul-
        "the hvs.example host",  # too short
        "whsec_short",
        "NRAK-lowercase-is-not-a-key-xxxxxxxx",
        "SSWS is Okta's scheme name",
        "public key: -----BEGIN PUBLIC KEY-----",
    ],
)
def test_lookalikes_not_flagged(text: str) -> None:
    assert not [f for f in find_sensitive(text) if f.kind == "secret"], text


def test_new_rules_same_with_and_without_prefilter() -> None:
    text = ("filler text with nothing in it. " * 8) + " ".join(
        c.format(t=t) for t in TOKENS.values() for c in CONTEXTS[:2]
    )
    old = redact._PREFILTER_ON
    redact._PREFILTER_ON = False
    try:
        plain = find_sensitive(text)
    finally:
        redact._PREFILTER_ON = old
    assert find_sensitive(text) == plain
    assert len(plain) >= len(TOKENS)


@pytest.mark.parametrize(
    "probe",
    ["hv" + "s." * 100_000, "-----BEG" + "IN " + "A " * 100_000, "ATA" + "TT3" + "-" * 200_000,
     "SS" + "WS " + " " * 200_000 + "00"],
)
def test_new_rules_linear_on_200k(probe: str) -> None:
    start = time.process_time()
    find_sensitive(probe)
    assert time.process_time() - start < 5


def test_cef_puts_chain_hashes_before_caller_text() -> None:
    rec = {"seq": 3, "event": "tool_decision", "hash": "h" * 64, "prev_hash": "p" * 64,
           "data": {"tool": "x" * 50, "reasons": ["r"]}}
    line = format_cef(rec)
    assert line.index("cs3=") < line.index("cs1=")
    assert line.index("cs4=") < line.index("cs2=")


def test_udp_cut_keeps_valid_utf8_and_hashes() -> None:
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.bind(("127.0.0.1", 0))
    rx.settimeout(5)
    rec = {"seq": 1, "ts": "2026-12-18T00:00:00+00:00", "event": "tool_decision",
           "hash": "a" * 64, "prev_hash": "b" * 64,
           "data": {"tool": "\U0001f600" * 1023, "reasons": ["\U0001f600" * 1023] * 3}}
    try:
        SyslogSink(f"udp://127.0.0.1:{rx.getsockname()[1]}").write(rec)
        msg = rx.recv(65536)
    finally:
        rx.close()
    assert len(msg) <= MAX_UDP_BYTES
    text = msg.decode("utf-8")  # strict: no half character at the cut
    assert "cs3=" + "a" * 64 in text and "cs4=" + "b" * 64 in text


def test_non_ascii_checkpoint_hash_is_a_mismatch_not_a_crash() -> None:
    from agentsec.middleware.audit import GENESIS_HASH, compute_hash

    body = {"seq": 0, "prev_hash": GENESIS_HASH, "event": "x"}
    rec = {**body, "hash": compute_hash(body)}
    for bad in ("\u00e9" * 64, "\ud800"):
        res = verify_records([rec], checkpoint={"seq": 0, "hash": bad})
        assert not res.ok and "checkpoint" in res.reason
