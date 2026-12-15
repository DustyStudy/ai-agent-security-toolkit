"""r36: bytes-keyed header dicts, NamedTuples, and a last record that lost its newline."""

from __future__ import annotations

import collections
import json
from typing import NamedTuple

import pytest

from agentsec.middleware.audit import AuditLogger, FileSink, MemorySink, verify_file

S = "Zq" + "8vW3kLm9" + "Tx"


def logged(**data):
    return json.dumps(AuditLogger(MemorySink(), log_content=True).log("tool_result", **data))


@pytest.mark.parametrize(
    "name",
    [b"authorization", b"cookie", b"proxy-authorization", b"set-cookie", b"x-api-key"],
)
def test_asgi_bytes_header_dict_redacted(name):
    # dict(scope["headers"]) in ASGI.
    headers = dict([(b"host", b"api.internal"), (name, b"Bearer " + S.encode())])
    out = logged(headers=headers)
    assert S not in out
    assert name.decode() in out and "api.internal" in out


def test_bytes_dict_without_credential_kept():
    out = logged(headers={b"accept": b"text/plain", b"x-request-id": b"abc123"})
    assert '"accept": "text/plain"' in out and '"x-request-id": "abc123"' in out


class DbCreds(NamedTuple):
    user: str
    password: str


@pytest.mark.parametrize(
    "creds",
    [DbCreds("bob", S), collections.namedtuple("Creds", "user password")("bob", S)],
)
def test_namedtuple_fields_redacted(creds):
    out = logged(creds=creds)
    assert S not in out
    assert '"user": "bob"' in out


def test_plain_tuple_still_a_list():
    assert '"t": ["a", 1]' in logged(t=("a", 1))


def _two_records(path):
    log = AuditLogger(FileSink(path))
    log.log("x", a=1)
    log.log("x", a=2)
    return path.read_bytes()


def test_lost_final_newline_resumes(tmp_path):
    p = tmp_path / "a.jsonl"
    p.write_bytes(_two_records(p).rstrip(b"\r\n"))  # cut just before the newline
    AuditLogger(FileSink(p)).log("x", a=3)
    assert verify_file(p).ok
    assert verify_file(p).records_checked == 3
    assert b"}{" not in p.read_bytes() and b"\r\r" not in p.read_bytes()


def test_lost_newline_lone_cr(tmp_path):
    p = tmp_path / "a.jsonl"
    raw = _two_records(p)
    crlf = raw.rstrip(b"\r\n").replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    p.write_bytes(crlf + b"\r")  # cut between "\r" and "\n"
    AuditLogger(FileSink(p)).log("x", a=3)
    res = verify_file(p)
    assert res.ok and res.records_checked == 3


def test_tampered_unterminated_last_record_refused(tmp_path):
    p = tmp_path / "a.jsonl"
    raw = _two_records(p).rstrip(b"\r\n")
    p.write_bytes(raw.replace(b'"a":2', b'"a":9'))
    with pytest.raises(ValueError, match="not a valid record"):
        AuditLogger(FileSink(p))
    assert p.read_bytes() == raw.replace(b'"a":2', b'"a":9')  # left untouched
