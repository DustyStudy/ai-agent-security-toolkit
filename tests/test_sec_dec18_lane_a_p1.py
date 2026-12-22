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

# Live loopback sockets: Windows retries a dropped SYN after 3 s, so loaded runners need room.
LIVE_S = 30.0

_H = "0123456789abcdef"
_M = "aB3xQ9"  # mixed alphanumerics

# Fake tokens, assembled from pieces so secret scanners do not flag this file.
TOKENS = {
    "vault_service": "hv" + "s.CAESI" + "Jx7" * 30,
    "vault_batch": "hv" + "b.AAAAAQ" + "Kx5+" * 25,
    "stripe_webhook": "wh" + "sec_" + _M * 6,
    "pulumi": "pu" + "l-" + (_H * 3)[:40],
    "doppler": "dp" + ".pt." + _M * 8,
    "linear": "lin" + "_api_" + _M * 6 + "aB3x",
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

CONTEXTS = (
    "vault login {t}",
    "Ready! Your webhook signing secret is {t} (^C to quit)",
    "echo {t} | tool login",
    "{t}",
    "got '{t}'.",
)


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
    old = redact.scan._PREFILTER_ON
    redact.scan._PREFILTER_ON = False
    try:
        plain = find_sensitive(text)
    finally:
        redact.scan._PREFILTER_ON = old
    assert find_sensitive(text) == plain
    assert len(plain) >= len(TOKENS)


@pytest.mark.parametrize(
    "probe",
    [
        "hv" + "s." * 100_000,
        "-----BEG" + "IN " + "A " * 100_000,
        "ATA" + "TT3" + "-" * 200_000,
        "hv" + "s." + "a" * 200_000,
        ("gl" + "cbt-a") * 30_000,
        ("AT" + "BB") * 100_000,
        ("hv" + "s.aB") * 40_000,
        "sb" + "_secret_" + "aB_" * 70_000,
        "SS" + "WS " + " " * 200_000 + "00",
    ],
)
def test_new_rules_linear_on_200k(probe: str) -> None:
    start = time.process_time()
    find_sensitive(probe)
    assert time.process_time() - start < 5


def test_cef_puts_chain_hashes_before_caller_text() -> None:
    rec = {
        "seq": 3,
        "event": "tool_decision",
        "hash": "h" * 64,
        "prev_hash": "p" * 64,
        "actor": "a" * 9000,
        "session_id": "s" * 9000,
        "data": {"tool": "x" * 50, "reasons": ["r"]},
    }
    line = format_cef(rec)
    assert line.index("cs3=") < line.index("cs1=")
    assert line.index("cs4=") < line.index("suser=") < line.index("cs2=")


def test_udp_cut_keeps_valid_utf8_and_hashes() -> None:
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.bind(("127.0.0.1", 0))
    rx.settimeout(LIVE_S)
    rec = {
        "seq": 1,
        "ts": "2026-12-18T00:00:00+00:00",
        "event": "tool_decision",
        "hash": "a" * 64,
        "prev_hash": "b" * 64,
        "data": {"tool": "\U0001f600" * 1023, "reasons": ["\U0001f600" * 1023] * 3},
    }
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


@pytest.mark.parametrize(
    "xml",
    [
        "<property><value>{v}</value><name>db.pass" + "word</name></property>",
        "<property>\n  <value>{v}</value>\n  <description>the db</description>\n"
        "  <name>fs.s3a.secret.key</name>\n</property>",
    ],
)
def test_xml_value_before_name_is_redacted(xml: str) -> None:
    value = "Zq9" + "xW4" + "vT7pL2"
    assert value not in redact_text(xml.format(v=value), raw=True)[0]


def test_xml_value_before_ordinary_name_is_kept() -> None:
    text = "<property><value>8020</value><name>dfs.port</name></property>"
    assert redact_text(text, raw=True)[0] == text


@pytest.mark.parametrize("probe", ["<value>" + "a " * 100_000, "<value>a</value>" * 15_000])
def test_xml_value_first_linear(probe: str) -> None:
    start = time.process_time()
    find_sensitive(probe)
    assert time.process_time() - start < 5


_DOT = "."
DOTTED_NAMES = [
    "jwt" + _DOT + "secret" + _DOT + "key",
    "app" + _DOT + "signing" + _DOT + "key",
    "fs" + _DOT + "s3a" + _DOT + "secret" + _DOT + "key",
    "aws" + _DOT + "secret" + _DOT + "access" + _DOT + "key",
    "security" + _DOT + "private" + _DOT + "key",
    "fs.azure" + _DOT + "account" + _DOT + "key" + _DOT + "acct.blob.core.windows.net",
]


@pytest.mark.parametrize("name", DOTTED_NAMES)
@pytest.mark.parametrize("sep", ["=", ": ", " = "])
def test_dotted_credential_key_names(name: str, sep: str) -> None:
    value = "Zq9" + "xW4" + "vT7pL2"
    assert value not in redact_text(name + sep + value, raw=True)[0]


@pytest.mark.parametrize("name", DOTTED_NAMES)
def test_dotted_names_in_xml_either_order(name: str) -> None:
    value = "Zq9" + "xW4" + "vT7pL2"
    for xml in (
        f"<name>{name}</name><value>{value}</value>",
        f"<value>{value}</value>\n<name>{name}</name>",
    ):
        assert value not in redact_text(xml, raw=True)[0], xml


@pytest.mark.parametrize(
    "text", ["cache" + _DOT + "key=user42", "primary" + _DOT + "key: id", "keyboard.layout=us"]
)
def test_dotted_ordinary_keys_kept(text: str) -> None:
    assert redact_text(text, raw=True)[0] == text


@pytest.mark.parametrize(
    "text",
    [
        "from x import api" + "_org_ListOrganizationMembersResponse",
        "def api" + "_org_getOrganizationMembershipsByUserId(self): pass",
        "const sb" + "_secret_manager_client_factory_instance = 1",
        "fig" + "d_component_library_reference_name_v2_long = 3",
        "gl" + "sa_service_account_token_rotation_helper_func = 1",
        "import hv" + "s.configuration_management_module",
        "ls hv" + "s.backup_2026_12_18_nightly_archive.tar",
        "lin" + "_api_ThisIsAVeryLongJavaIdentifierNameForTestingPurpose",
        "HR" + "KU-PLATFORM-ENGINEERING-RUNBOOK-SECTION-4",
        "ATA" + "TT3ImplementationNotesForTheDeprecatedEndpoints",
        "pkg: gl" + "agent-kubernetes-integration-helm-chart",
        "https://docs.example.com/tokens/#gl" + "cbt-ci-build-token-prefix-docs",
    ],
)
def test_code_identifiers_with_vendor_prefixes_not_flagged(text: str) -> None:
    assert not [f for f in find_sensitive(text) if f.kind == "secret"], text


@pytest.mark.parametrize(
    "token",
    [
        "lin" + "_oauth_" + _H * 4,
        "sb" + "p_v0_" + (_H * 3)[:40],
        "AT" + "BB" + _M * 6,
        "gl" + "c_eyJ" + _M * 8,
        "ss" + "ws 00" + _M * 7,
        "gl" + "wt-" + _M * 4,
    ],
)
def test_more_bare_vendor_tokens(token: str) -> None:
    assert token[-12:] not in redact_text("use " + token + " now", raw=True)[0]


@pytest.mark.parametrize(
    "text",
    [
        "const lin" + "_api_GetUserV2WithAuthAndScopeName1234567890 = 1",
        "https://docs.example.org/account" + _DOT + "key" + _DOT + "readme=published",
    ],
)
def test_codex_false_positives_kept(text: str) -> None:
    assert redact_text(text, raw=True)[0] == text
