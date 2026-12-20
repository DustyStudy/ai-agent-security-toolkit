"""Stage 3 size caps: audit redaction reads a bounded prefix of each field and of each record,
and the library leak validators refuse text past the scan limit instead of scanning it."""

from __future__ import annotations

import base64
import json
import os
import time

from agentsec.middleware import AuditLogger, MemorySink
from agentsec.middleware.redact import DEFAULT_MAX_SCAN_CHARS
from agentsec.middleware.validators.base import Action
from agentsec.middleware.validators.leaks import PIIValidator, SecretLeakValidator
from tests.conftest import fake_aws_key, fake_github_token

MAX = 4000  # AuditLogger's default max_field_chars
LOOKAHEAD = 4096  # audit.REDACT_LOOKAHEAD
FILLER = "lorem ipsum dolor sit amet "


def _filler(n: int) -> str:
    return (FILLER * (n // len(FILLER) + 1))[:n]


def _no_fragment(record: dict, secret: str) -> None:
    blob = json.dumps(record)
    for i in range(len(secret) - 7):
        for j in range(i + 8, len(secret) + 1):
            assert secret[i:j] not in blob, (secret[i:j], i, j)


def _with_secret_at(at: int, secret: str, total: int = 50_000) -> str:
    head = _filler(at - 1) + " "
    return head + secret + " " + _filler(total - len(head) - len(secret) - 1)


def _log(**data):
    sink = MemorySink()
    AuditLogger(sink, chain_key=None).log("model_output", **data)
    return sink.records[0]


def test_secret_straddling_max_field_chars_is_redacted_whole():
    for secret in (fake_aws_key(), fake_github_token()):
        record = _log(text=_with_secret_at(MAX - 5, secret))
        field = record["data"]["text"]
        assert set(field) == {"truncated", "sha256", "length"}
        assert len(field["truncated"]) <= MAX
        _no_fragment(record, secret)


def test_secret_straddling_the_pre_truncation_boundary_leaves_no_fragment():
    for secret in (fake_aws_key(), fake_github_token()):
        for at in range(MAX + LOOKAHEAD - len(secret), MAX + LOOKAHEAD + 2):
            _no_fragment(_log(text=_with_secret_at(at, secret)), secret)


def test_a_long_redaction_does_not_pull_a_cut_secret_into_view():
    # A 5 KB key block redacts to ~30 chars: the text after it moves left by more than the
    # lookahead, so a secret cut at the pre-truncation boundary would land inside the kept part.
    body = "\n".join(base64.b64encode(os.urandom(48)).decode() for _ in range(80))
    label = "RSA PRIV" + "ATE KEY"
    pem = "-----BEGIN " + label + "-----\n" + body + "\n-----END " + label + "-----"
    secret = fake_aws_key()
    for at in (MAX + LOOKAHEAD - 12, MAX + LOOKAHEAD - 8):
        text = pem + " " + _with_secret_at(at - len(pem) - 1, secret)
        assert text.index(secret) == at
        record = _log(text=text)
        _no_fragment(record, secret)
        assert body[:40] not in json.dumps(record)


def test_short_and_mid_size_fields_are_unchanged():
    key = fake_aws_key()
    record = _log(short=f"key {key}", mid=_filler(MAX + 100))
    assert record["data"]["short"] == "key [REDACTED:aws_access_key_id]"
    mid = record["data"]["mid"]
    assert mid["truncated"] == _filler(MAX) and mid["length"] == MAX + 100


def test_long_field_length_counts_the_dropped_tail():
    record = _log(text=_filler(100_000))
    assert record["data"]["text"]["length"] == 100_000


def test_argv_list_secret_near_the_cap_is_redacted():
    pw = "Zq9xLm2wQp7r"
    for pad in (MAX - 20, MAX + LOOKAHEAD - 20, 30_000):
        argv = ["mysql", "-h", "db", _filler(pad), "--password", pw, "-e", _filler(20_000)]
        record = _log(argv=argv)
        assert pw not in json.dumps(record), pad
        assert record["data"]["argv"][4] == "--password"


def test_record_cap_replaces_fields_past_it_and_never_logs_them_raw():
    from agentsec.middleware.audit import MAX_RECORD_CHARS

    n = MAX_RECORD_CHARS // MAX + 10  # each 4000-char field is read whole
    fields = {f"f{i:04d}": _filler(MAX - 50) for i in range(n)}
    fields["zz_last"] = f"key {fake_aws_key()}"
    record = _log(**fields)
    data = record["data"]
    assert data["f0000"] == _filler(MAX - 50)
    # Keys are redacted too, so past the cap they go the same way (kept apart by "#n").
    assert "zz_last" not in data and len(data) == len(fields)
    assert sum(v == "[TRUNCATED:record_cap]" for v in data.values()) >= 5
    assert list(data.values())[-1] == "[TRUNCATED:record_cap]"
    assert fake_aws_key() not in json.dumps(record)


def test_record_cap_is_per_record():
    from agentsec.middleware.audit import MAX_RECORD_CHARS

    sink = MemorySink()
    log = AuditLogger(sink, chain_key=None)
    big = {f"f{i}": _filler(MAX - 50) for i in range(MAX_RECORD_CHARS // MAX + 10)}
    log.log("a", **big)
    log.log("b", text=f"key {fake_aws_key()}")
    assert sink.records[1]["data"]["text"] == "key [REDACTED:aws_access_key_id]"


def _gm1(n: int) -> str:
    unit = "value="
    return (unit * (n // len(unit) + 1))[:n]


def _log_time(value) -> float:
    log = AuditLogger(MemorySink(), chain_key=None)
    start = time.thread_time()
    log.log("model_output", text=value)
    return time.thread_time() - start


def test_logging_a_huge_adversarial_field_costs_about_an_8k_one():
    # The backslash makes the field read with its escapes decoded too (up to 4 levels), which
    # the old code did up to DEFAULT_MAX_SCAN_CHARS: 199,000 chars was its costliest size.
    small, large = "\\n" + _gm1(8 * 1024), "\\n" + _gm1(199_000)
    runs = [(_log_time(small), _log_time(large)) for _ in range(3)]
    t8, t200 = min(r[0] for r in runs), min(r[1] for r in runs)
    assert t200 < 3 * t8 + 0.05, (t8, t200)  # 0.05 s: Windows' 15.6 ms CPU-clock tick
    assert t200 < 2.0, (t8, t200)


def test_logging_a_huge_adversarial_argv_part_costs_about_an_8k_one():
    small = ["mysql", "--user", "x", _gm1(8 * 1024)]
    large = ["mysql", "--user", "x", _gm1(200 * 1024)]
    runs = [(_log_time(small), _log_time(large)) for _ in range(3)]
    t8, t200 = min(r[0] for r in runs), min(r[1] for r in runs)
    assert t200 < 3 * t8 + 0.05, (t8, t200)
    assert t200 < 2.0, (t8, t200)


def test_leak_validators_block_text_past_the_scan_limit():
    too_long = "x " * (DEFAULT_MAX_SCAN_CHARS // 2) + fake_aws_key() + " 123-45-6789"
    for validator in (SecretLeakValidator(), PIIValidator()):
        (v,) = validator.check(too_long)
        assert v.action is Action.BLOCK and "too long to scan" in v.message
        assert v.detail == {"kind": "scan_limit", "length": len(too_long)}
        assert validator.sanitize(too_long) == "[REDACTED:scan_limit]"


def test_leak_validators_scan_text_at_the_limit():
    at_limit = fake_aws_key() + " 123-45-6789 " + "x" * DEFAULT_MAX_SCAN_CHARS
    at_limit = at_limit[:DEFAULT_MAX_SCAN_CHARS]
    assert SecretLeakValidator().check(at_limit)[0].action is Action.REDACT
    assert fake_aws_key() not in SecretLeakValidator().sanitize(at_limit)
    assert [v.message for v in PIIValidator().check(at_limit)] == ["us_ssn detected in output"]
