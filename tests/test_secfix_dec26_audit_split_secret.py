"""I-1: a secret longer than the redaction lookahead, split where a long field is cut before it is
redacted, leaves no part of itself in the audit record. Ordinary long text keeps its preview."""

from __future__ import annotations

import base64
import json
import random

import pytest

from agentsec.middleware import AuditLogger, MemorySink
from agentsec.middleware.audit import REDACT_LOOKAHEAD, TOP_FIELD_CHARS
from tests.conftest import fake_aws_key

MAX = 4000  # AuditLogger's default max_field_chars
WINDOW = MAX + REDACT_LOOKAHEAD
RND = random.Random(26)
ALNUM = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
# Every character the url_credentials rule takes in a password, quotes apart.
PUNCT = "!$%&()*+,-.:;=?[]^_{|}~#\\"


def _chars(n: int, chars: str = ALNUM) -> str:
    return "".join(RND.choices(chars, k=n))


def _jwt(claims_chars: int) -> str:
    part = base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT"}').decode().rstrip("=")
    return f"{part}.eyJ{_chars(claims_chars)}.{_chars(342)}"


def _log(redact: bool = True, **data):
    sink = MemorySink()
    AuditLogger(sink, chain_key=None, redact=redact).log("tool_result", **data)
    return sink.records[0]


def _leaks(record: dict, secret: str) -> list[str]:
    blob = json.dumps(record, ensure_ascii=False)
    pieces = [secret[i : i + 12] for i in range(0, len(secret) - 12, 6)]
    return [p for p in pieces if p in blob or json.dumps(p)[1:-1] in blob]


def _everywhere(secret: str, text: str) -> None:
    """``text`` through each place that keeps the head of a cut text."""
    assert not _leaks(_log(output=text), secret)
    assert not _leaks(_log(output={"note": text}), secret)
    assert not _leaks(_log(output={text: 1}), secret)
    assert not _leaks(_log(args=["curl", "-H", text, "https://x.example"]), secret)
    sink = MemorySink()
    fields = {"remediation": text, "agent_id": text}
    AuditLogger(sink, chain_key=None).log("tool_decision", fields, tool="t")
    assert not _leaks(sink.records[0], secret)


@pytest.mark.parametrize(
    ("claims", "before"), [(5000, 3500), (5000, 300), (12_000, 0), (12_000, 2000)]
)
def test_long_jwt_across_the_cut_leaves_nothing(claims, before):
    token = _jwt(claims)
    _everywhere(token, "log line\n" * (before // 9) + "session " + token + " done")


@pytest.mark.parametrize("scheme", ["https", "postgres", "mongodb+srv", "redis"])
@pytest.mark.parametrize("size", [4500, 9000])
def test_long_url_password_across_the_cut_leaves_nothing(scheme, size):
    password = _chars(size, ALNUM + PUNCT)
    pad = "log line\n" * ((WINDOW - 4200) // 9) if size < 5000 else ""
    _everywhere(password, f"{pad}connect {scheme}://app:{password}@db.example/app")


@pytest.mark.parametrize("char", [*PUNCT, "@", '"', "'", "<", ">", "`", "é", "密"])
def test_each_character_a_url_password_may_hold(char):
    # The cut falls on each side of the character, and on it.
    for shift in (-1, 0, 1):
        head = "git clone https://deploy:"
        first = _chars(WINDOW - len(head) + shift)
        password = first[:50] + char + first[50:] + char + _chars(3000)
        assert not _leaks(_log(command=head + password + "@git.example/r.git"), password)


def test_url_password_in_json_with_escaped_slashes():
    password = _chars(9000, ALNUM + "!,:")
    text = json.dumps({"id": 1, "url": f"https://u:{password}@h.example/x"}).replace("/", "\\/")
    assert not _leaks(_log(output=text), password)


@pytest.mark.parametrize("user", ['"me"', "a'b'", "<user>", "`u`x", "o'neil", ""])
def test_url_password_after_a_user_name_with_quotes(user):
    password = _chars(9000, ALNUM + "!,:&")
    _everywhere(password, f"clone https://{user}:{password}@git.example/r.git")


def _esc(chars: str, form: str) -> str:
    return "".join(form.format(ord(c)) for c in chars)


FORMS = ["\\u{:04x}", "\\u{:04X}", "\\x{:02x}", "\\U{:08x}", "\\\\u{:04x}", "\\\\\\\\u{:04x}"]


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("escaped", ["//", ":", "://"])
def test_url_password_after_an_escaped_url_start(form, escaped):
    password = _chars(9000, ALNUM + "!,:&")
    head = "postgres://admin:".replace(escaped, _esc(escaped, form))
    text = f'backup failed {{"dsn":"{head}{password}@db.example"}} ' + "retry later " * 400
    _everywhere(password, text)


@pytest.mark.parametrize("sep", ["\u200b//", "/\u200b/", "\uff0f\uff0f", "/\x1b[0m/", "/\u0301/"])
def test_url_password_after_a_url_start_only_the_folded_text_shows(sep):
    password = _chars(9000, ALNUM + "!,:&")
    _everywhere(password, f"connect postgres:{sep}admin:{password}@db.example now")


@pytest.mark.parametrize("form", [*FORMS, "\x1b[01;31m"])
def test_a_token_whose_characters_are_escaped_across_the_cut(form):
    # .NET writes "+" as an escape. The cut falls on each character of the last one.
    first, rest = _chars(3000), _chars(3000)
    mark = _esc("-", form) if "{" in form else form
    for shift in range(len(mark) + 2):
        pad = "x " * 100 + " " * shift
        gap = _chars(WINDOW - len(pad) - len(first) - 2 * len(mark))
        token = first + mark + gap
        text = f"{pad}{token}{mark}{rest}.{_chars(342)}"
        for secret in (first, gap):
            assert not _leaks(_log(output=text), secret)


@pytest.mark.parametrize("inner", ["\\t", "\\n", "\\x20", "[", "&"])
def test_a_match_inside_the_split_password_does_not_uncover_it(inner):
    # A rule that matches inside it makes the record hold the text with its escapes decoded: a
    # backslash-t in the password is a tab there, which would end the password.
    a, b, c = _chars(300), _chars(300), _chars(9000)
    text = f"connect https://app:{a}{inner}{b}!{fake_aws_key()}!{inner}{c}@db.example/app"
    for secret in (a, b, c):
        _everywhere(secret, text)


def test_a_match_inside_a_split_token_does_not_uncover_it():
    a, b = _chars(300), _chars(9000)
    text = f"session {a}.{fake_aws_key()}.{b}"
    for secret in (a, b):
        _everywhere(secret, text)


@pytest.mark.parametrize(
    "sep",
    ["\x1f", "\x00", "\x1b[3 1m", "\x1b]0;t\x07", "\x90", "\x1b\x01[31m"],
    ids=ascii,
)
def test_a_token_split_by_control_characters_across_the_cut(sep):
    """find_sensitive reads the token past these, so uncut it is redacted."""
    token = _jwt(9000)
    split = sep.join(token[i : i + 300] for i in range(0, len(token), 300))
    _everywhere(token, "session " + split + " ok " + "word " * 4000)


def test_text_before_a_split_secret_is_kept_and_redacted():
    key = fake_aws_key()
    text = f"first line, key {key}\nthen " + _jwt(12_000)
    kept = _log(output=text)["data"]["output"]
    assert kept["truncated"] == "first line, key [REDACTED:aws_access_key_id]\nthen "
    assert set(kept) == {"truncated", "sha256", "length"}


ORDINARY = {
    "prose": "lorem ipsum dolor sit amet " * 500,
    "json": json.dumps([{"id": i, "ok": True} for i in range(2000)], separators=(",", ":")),
    "json_numbers": '{"url":"http://h.example","ids":[' + ",".join(map(str, range(5000))) + "]}",
    "json_port": '{"url":"http://h.example:80","a":"b",' + '"k":"v",' * 3000 + '"z":0}',
    "json_in_json": json.dumps('{"url":"http://h.example:80","k":[' + '"v",' * 4000 + "0]}"),
    "code": "def f(a, b):\n    return a + b\n" * 500,
    "csv": "1,2,3\n" * 3000,
    "json_escaped": json.dumps({"url": "http://h.example:80/", "s": "a <b>\n\u00e9 " * 2000}),
    "query": "https://u:p@h.example?" + "a=1&b=2&" * 2000,
    "no_spaces": "你好，世界。" * 3000,
}


@pytest.mark.parametrize("kind", ORDINARY)
def test_ordinary_long_text_keeps_its_preview(kind):
    text = ORDINARY[kind]
    kept = _log(output=text)["data"]["output"]
    assert kept["length"] >= len(text) - 100
    if kind == "query":  # its short password is redacted as in a short field
        text = text.replace(":p@", ":[REDACTED:url_credentials]@")
    assert kept["truncated"] == text[:MAX]


def test_redact_off_keeps_the_preview_as_it_was():
    for text in (_jwt(12_000), f"https://u:{_chars(9000)}@h/"):
        assert _log(redact=False, output=text)["data"]["output"]["truncated"] == text[:MAX]
        sink = MemorySink()
        AuditLogger(sink, chain_key=None, redact=False).log("e", {"remediation": text})
        assert sink.records[0]["remediation"].startswith(text[:TOP_FIELD_CHARS] + "...sha256:")
