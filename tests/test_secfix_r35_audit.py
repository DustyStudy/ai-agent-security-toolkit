"""r35: curly-quoted labels and pairs, getopt ('-p', pw) pairs, spaced bytes()/bytearray()
wrapped pairs, and the field-name list carve-out, in the audit log."""

from __future__ import annotations

import getopt
import json

import pytest

from agentsec.middleware.audit import AuditLogger, MemorySink

S = "Zq" + "8vW3kLm9" + "Tx"
L = "correct_" + "horse_battery"
PW = "pass" + "word"
KEY = "x-api-" + "key"
P = "-" + "p"
LS, RS, LD, RD = "‘", "’", "“", "”"
FD, FS = "＂", "＇"


def logged(**data):
    return json.dumps(
        AuditLogger(MemorySink(), log_content=True).log("tool_result", **data), ensure_ascii=False
    )


@pytest.mark.parametrize(
    "text",
    [
        f"{{{LD}{PW}{RD}: {LD}{S}{RD}}}",
        f"{LD}{KEY}{RD}: {LD}{S}{RD}",
        f"[({LD}{KEY}{RD}, {LD}{S}{RD})]",
        f"[({LS}{PW}{RS}, {LS}{S}{RS})]",
        f"[({FD}{PW}{FD}, {FS}{S}{FS})]",
        f"{{{LD}{PW}{RD}: {LD}{S}{RD}, 'a': 1}}",
    ],
)
def test_curly_quoted_label_redacted(text):
    out = logged(text=text)
    assert S not in out and "[REDACTED:" in out


def test_curly_quotes_kept_around_redaction():
    out = logged(text=f"{LD}{KEY}{RD}: {LD}{S}{RD}")
    assert f"{LD}{KEY}{RD}" in out


def test_curly_quoted_plain_label_untouched():
    text = f"{LD}name{RD}: {LD}alice{RD}"
    assert text in logged(text=text)


def test_getopt_p_pair_redacted():
    opts, _ = getopt.getopt(["-u", "admin", P, S], "u:p:")
    assert S not in logged(v=opts)
    assert S not in logged(text=repr(opts))
    assert "admin" in logged(v=opts)


@pytest.mark.parametrize("value", [[(P, S)], (P, S), [(P, S, "x")]])
def test_p_pair_object_redacted(value):
    out = logged(v=value)
    assert S not in out and "[REDACTED:" in out


@pytest.mark.parametrize("value", ["3306", "-v", "--verbose"])
def test_p_pair_port_or_flag_kept(value):
    assert value in logged(v=[(P, value)])
    assert value in logged(text=f"[('{P}', '{value}')]")


@pytest.mark.parametrize(
    "text",
    [
        f"[(bytes( b'{PW}' ), bytes( b'{S}' ))]",
        f"[(bytearray( b'{KEY}' ), bytearray( b'{S}' ))]",
        f"[(bytearray(\n b'{KEY}'),\n bytearray(\n b'{S}'))]",
    ],
)
def test_spaced_bytes_wrapped_pair_redacted(text):
    assert S not in logged(text=text)


@pytest.mark.parametrize("value", [(PW, L, "x"), [[PW, L, "note"]]])
def test_underscore_value_is_not_a_field_name(value):
    out = logged(v=value)
    assert L not in out and "[REDACTED:" in out


@pytest.mark.parametrize(
    "value",
    [
        [PW, "department", "location"],
        [PW, "user_name", "email"],
        [PW, "first_name", "last_name"],
        [PW, "created", "status"],
        [PW, "api_key", "email"],
    ],
)
def test_field_name_list_kept(value):
    out = logged(v=value)
    assert all(v in out for v in value[1:])


# r35 review: a path or a port mapping after -p is mkdir -p / docker -p, not a password.
@pytest.mark.parametrize(
    "value", ["8080:80", "127.0.0.1:8080:80", "8080:80/tcp", "build/out", "src\\app", "build/"]
)
def test_p_pair_path_or_port_mapping_kept(value):
    shown = json.dumps(value)[1:-1]
    assert shown in logged(v=[(P, value)])
    assert shown in logged(argv=[P, value])
    assert shown in logged(text=f"[('{P}', '{value}')]")
    assert shown in logged(text=f"({LS}{P}{RS}, {LS}{value}{RS})")


def test_p_pair_word_still_redacted():
    word = "bu" + "ild"
    assert word not in logged(v=[(P, word)])
    assert word not in logged(text=f"[('{P}', '{word}')]")
