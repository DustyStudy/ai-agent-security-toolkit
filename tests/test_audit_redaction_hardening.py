"""Credential key names, torn audit tails, and command-line secrets."""

from __future__ import annotations

import io
import json
import logging
import time

import pytest

from agentsec.middleware.audit import AuditLogger, FileSink, MemorySink, TeeSink, verify_file
from agentsec.middleware.cef import CefSink
from agentsec.middleware.dlp import DlpPolicy
from agentsec.middleware.redact import redact_text
from agentsec.sandbox.guard import ToolGuard
from agentsec.sandbox.policy import Policy
from agentsec.types import ToolCall

VALUE = "Zq7-sample-private-value"


@pytest.mark.parametrize(
    "key",
    [
        "SecretAccessKey",
        "SessionToken",
        "aws_secret_access_key",
        "AWS_SECRET_ACCESS_KEY",
        "secretKey",
        "secret_key",
        "private_key",
        "idToken",
        "sessionToken",
        "bearerToken",
        "apiToken",
        "appSecret",
        "signing_key",
        "signing-key",
        "db.password",
        "credential",
        "Credentials",
        "secretaccesskey",
        "sessiontoken",
    ],
)
def test_credential_named_keys_are_redacted_whatever_the_value_looks_like(key):
    sink = MemorySink()
    AuditLogger(sink).log("tool_request", args={key: VALUE}, **{key: "short"})
    blob = json.dumps(sink.records)
    assert VALUE not in blob and "short" not in blob


@pytest.mark.parametrize(
    "key", ["AccessKeyId", "access_key_id", "Key", "key", "public_key", "max_tokens", "keyboard"]
)
def test_keys_that_only_resemble_credentials_stay_readable(key):
    sink = MemorySink()
    AuditLogger(sink).log("tool_request", args={key: "plain-value"})
    assert sink.records[0]["data"]["args"] == {key: "plain-value"}


def _torn(path):
    with path.open("a", encoding="utf-8") as fh:
        fh.write('{"seq": 1, "ha')  # hook killed mid-write


def test_torn_final_line_is_set_aside_and_the_chain_resumes(tmp_path, caplog):
    path = tmp_path / "audit.jsonl"
    first = AuditLogger(FileSink(path)).log("prompt", text="hi")
    _torn(path)
    with caplog.at_level(logging.WARNING, logger="agentsec.audit"):
        resumed = AuditLogger(FileSink(path))
    record = resumed.log("prompt", text="again")
    assert record["seq"] == 1 and record["prev_hash"] == first["hash"]
    result = verify_file(path)
    assert result.ok and result.records_checked == 2
    (aside,) = tmp_path.glob("audit.jsonl.torn-*")
    assert aside.read_bytes() == b'{"seq": 1, "ha'
    assert "torn write" in caplog.text and aside.name in caplog.text


def test_a_file_holding_only_a_torn_line_starts_a_new_chain(tmp_path):
    path = tmp_path / "audit.jsonl"
    path.write_text('{"seq": 0, "ev', encoding="utf-8")
    assert AuditLogger(FileSink(path)).log("prompt")["seq"] == 0
    assert verify_file(path).ok


def test_verify_stays_strict_about_a_torn_line(tmp_path):
    path = tmp_path / "audit.jsonl"
    AuditLogger(FileSink(path)).log("prompt", text="hi")
    _torn(path)
    assert not verify_file(path).ok
    assert not list(tmp_path.glob("*.torn-*"))  # verifying never repairs


@pytest.mark.parametrize(
    "tail",
    [
        "not json\n",  # complete line: someone wrote it, no crash did
        '{"seq": 1}',  # valid JSON without a newline: cannot tell what it was
        'garbage\n{"seq": 2, "ha',  # torn line after other damage
    ],
)
def test_other_corruption_still_refuses_and_is_left_alone(tmp_path, tail):
    path = tmp_path / "audit.jsonl"
    AuditLogger(FileSink(path)).log("prompt", text="hi")
    with path.open("a", encoding="utf-8", newline="") as fh:
        fh.write(tail)
    with pytest.raises(ValueError, match="torn write"):
        AuditLogger(FileSink(path))
    if not tail.endswith("ha"):
        assert not list(tmp_path.glob("*.torn-*"))


def test_resume_reads_the_tail_not_the_whole_file(tmp_path):
    path = tmp_path / "audit.jsonl"
    logger = AuditLogger(FileSink(path))
    last = [logger.log("prompt", text="x" * 3000) for _ in range(60)][-1]  # > one 64 KiB block
    # Damage at the start is verify's business; resuming must not have to read that far.
    raw = path.read_bytes()
    path.write_bytes(b"\xff" * 10 + raw[10:])
    assert FileSink(path).last_record() == last
    # A record larger than the first block is still found whole.
    big = AuditLogger(FileSink(path), max_field_chars=500_000).log("prompt", text="y " * 100_000)
    assert FileSink(path).last_record() == big


@pytest.mark.parametrize(
    "command",
    [
        f"curl -u alice:{VALUE} https://example.test",
        f"curl -s https://example.test/a?b=1&c=2 --user 'alice:{VALUE}'",
        f'curl -u "alice:{VALUE}" https://example.test',
        f"tool --password {VALUE} --verbose",
        f"tool --token {VALUE}",
        f"tool --secret '{VALUE}'",
        f"tool --api-key {VALUE}",
        f'tool --client-secret "{VALUE}"',
        f"mysql -u root -p{VALUE} shop",
        f"mysql -h db.internal -p {VALUE}",
        f"sshpass -p {VALUE} ssh ops@host",
        f"docker login registry.example.test -u alice -p {VALUE}",
        'curl --header "Authorization: Bearer Zq7-short"',
        "curl -H 'Authorization: Bearer Zq7-short'",
    ],
)
def test_command_line_secrets_are_redacted(command):
    redacted, findings = redact_text(command)
    assert "Zq7" not in redacted and findings
    assert "alice" in redacted or "alice" not in command  # the user name is context
    assert redact_text(redacted)[0] == redacted  # idempotent


@pytest.mark.parametrize(
    "command",
    [
        "mysql -P 3306 -h db.internal shop",
        "mysql -u root -p -h db.internal",
        "tool --password --verbose",
        "tool --token-file /run/secrets/token",
        "tool --max-tokens 1024",
        "curl -u alice https://example.test",
        "grep -p pattern file",
    ],
)
def test_lookalike_flags_are_left_alone(command):
    assert redact_text(command) == (command, [])


def test_command_names_repeated_many_times_stay_cheap():
    text = "curl mysql docker login " * 8000  # just under the scan limit
    start = time.perf_counter()
    redact_text(text)
    assert time.perf_counter() - start < 5


@pytest.mark.parametrize("card", [4012888888881881, 4012888888881881.0])
def test_numeric_card_is_redacted_like_its_decimal_text(card):
    # DLP scans a JSON number as its decimal text, so the audit log must too.
    sink = MemorySink()
    audit = AuditLogger(sink, log_content=False)
    audit.log("tool_result", result={"card_number": card, "rows": [card], "count": 3, "ok": True})
    result = sink.records[0]["data"]["result"]
    assert "4012888888881881" not in json.dumps(result)
    assert result["card_number"].startswith("[REDACTED:payment_card]")
    assert result["rows"][0].startswith("[REDACTED:payment_card]")
    assert (result["count"], result["ok"]) == (3, True)  # other numbers stay numbers


def test_numeric_card_kept_when_redaction_is_off():
    sink = MemorySink()
    AuditLogger(sink, redact=False).log("e", n=4012888888881881)
    assert sink.records[0]["data"]["n"] == 4012888888881881


def test_toolguard_numeric_card_is_not_logged_or_forwarded():
    mem, buf = MemorySink(), io.StringIO()
    guard = ToolGuard(
        Policy.from_dict({"tools": {"pay": {}}}),
        audit=AuditLogger(TeeSink(mem, CefSink(buf)), log_content=False),
        dlp=DlpPolicy.from_dict({"categories": {"pii": {"tool_args": "block"}}}),
    )
    decision = guard.authorize(ToolCall(name="pay", arguments={"card": 4012888888881881}))
    assert not decision.allowed
    assert "4012888888881881" not in json.dumps(mem.records)
    assert "4012888888881881" not in buf.getvalue()


class _Opaque:
    """An object the logger knows nothing about, so it is logged as its repr."""

    def __init__(self, text: str) -> None:
        self.text = text

    def __repr__(self) -> str:
        return f"_Opaque(text={self.text!r})"


SECRETS = (
    "# prod\npassword=Sup3rS3cretXyz!\ntoken: abcdEFGH12345678\tapi_key="
    + "sk_"
    + "abcdef1234567890"
)


def test_mcp_tool_result_model_is_redacted_as_text():
    # repr() of a CallToolResult escapes newlines as "\n" text; the key after it then has
    # no word boundary and the assignment rules missed it.
    from mcp.types import CallToolResult, TextContent

    sink = MemorySink()
    AuditLogger(sink).log(
        "tool_result",
        result=CallToolResult(
            content=[TextContent(type="text", text=SECRETS)],
            structuredContent={"password": "Sup3rS3cretXyz!"},
        ),
    )
    logged = json.dumps(sink.records)
    for secret in ("Sup3rS3cretXyz", "abcdEFGH12345678", "sk_abcdef1234567890"):
        assert secret not in logged


@pytest.mark.parametrize("sep", ["\n", "\t", "\r", "\x0b", "\u2028"])
def test_repr_fallback_redacts_after_escaped_whitespace(sep):
    sink = MemorySink()
    AuditLogger(sink).log("tool_result", result=_Opaque(f"x{sep}password=Sup3rS3cretXyz!"))
    assert "Sup3rS3cretXyz" not in json.dumps(sink.records)


def test_mcp_json_text_result_is_redacted():
    # The MCP SDK sends a tool's dict result as to_json(indent=2) text, where a newline
    # inside a value is the two characters "\n".
    import pydantic_core
    from mcp.types import CallToolResult, TextContent

    payload = {"content": SECRETS}
    text = pydantic_core.to_json(payload, indent=2).decode()
    sink = MemorySink()
    logger = AuditLogger(sink)
    logger.log("tool_result", result=CallToolResult(content=[TextContent(type="text", text=text)]))
    logger.log("tool_result", result=text)
    logged = json.dumps(sink.records)
    for secret in ("Sup3rS3cretXyz", "abcdEFGH12345678", "sk_abcdef1234567890"):
        assert secret not in logged


def test_json_text_without_secrets_is_logged_unchanged():
    sink = MemorySink()
    text = '{"path": "C:\\\\new\\\\tmp", "note": "a\\nb"}'
    AuditLogger(sink, log_content=True).log("tool_result", result=text)
    assert sink.records[-1]["data"]["result"] == text


def test_repr_with_invalid_unicode_escape_does_not_raise():
    class _Raw:
        def __repr__(self) -> str:
            return "<x \\U00110000 password=Sup3rS3cretXyz!>"

    sink = MemorySink()
    AuditLogger(sink).log("tool_result", result=_Raw())
    logged = json.dumps(sink.records)
    assert "\\\\U00110000" in logged
    assert "Sup3rS3cretXyz" not in logged


@pytest.mark.parametrize("key", ["password", "api_key", "client_secret", "access_token"])
def test_backslash_escaped_quotes_in_a_shell_command_are_redacted(key):
    # Claude writes curl -d "{\"password\": \"...\"}": the backslash sits between the key
    # and the ":", so the assignment rules only match once \" is decoded.
    command = (
        'curl -X POST https://api.example.com/login -d "{\\"user\\": \\"admin\\", '
        f'\\"{key}\\": \\"Zx9Qm2Lk8Pq4Rt6V\\"}}"'
    )
    sink = MemorySink()
    AuditLogger(sink).log("tool_request", arguments={"command": command})
    assert "Zx9Qm2Lk8Pq4Rt6V" not in json.dumps(sink.records)


@pytest.mark.parametrize("depth", [1, 2, 3])
def test_json_text_holding_json_text_is_redacted(depth):
    # An HTTP tool's result is JSON text whose body is itself JSON text, maybe more than once.
    import pydantic_core

    body: object = {
        "access_token": "Tk" + "9Qm2Lk8Pq4Rt6Vxy",
        "refresh_token": "Rf" + "9Qm2Lk8Pq4Rt6Vxy",
        "password": "Sup3rS3cretXyz!",
        "Authorization": "Basic dXNlcjpTdXAzclMzY3JldFh5eiE=",
    }
    for _ in range(depth):
        body = json.dumps(body)
    text = pydantic_core.to_json({"status": 200, "body": body}, indent=2).decode()
    sink = MemorySink()
    AuditLogger(sink).log("tool_result", result=text)
    logged = json.dumps(sink.records)
    for secret in ("9Qm2Lk8Pq4Rt6Vxy", "Sup3rS3cretXyz", "dXNlcjpTdXAzclMzY3JldFh5eiE"):
        assert secret not in logged


def test_escaped_quotes_after_an_escaped_newline_are_redacted():
    text = '{"body": "{\\n\\"password\\": \\"Sup3rS3cretXyz!\\"}"}'
    sink = MemorySink()
    AuditLogger(sink).log("tool_result", result=text)
    assert "Sup3rS3cretXyz" not in json.dumps(sink.records)


def test_backslash_escaped_quotes_in_a_dict_key_are_redacted():
    # Keys go through the same decode-first pass as values, so \" does not end the value.
    sink = MemorySink()
    AuditLogger(sink).log("tool_result", result={'{\\"password\\": \\"Zx9Qm2Lk8Pq4Rt6V\\"}': 1})
    assert "Zx9Qm2Lk8Pq4Rt6V" not in json.dumps(sink.records)


@pytest.mark.parametrize(
    ("text", "tail"),
    [
        # .NET's default JSON encoder writes quotes and plus signs as backslash-u escapes.
        ('{"cmd":"mysql --password=\\u0022correct horse battery staple\\u0022 db"}', "battery"),
        ("export CLIENT_SECRET=\\u0027abc def ghi jkl\\u0027", "ghi jkl"),
        ("Authorization: Bearer abcDEF123\\u002Bxyz789secretTail", "secretTail"),
    ],
)
@pytest.mark.parametrize("as_key", [False, True])
def test_unicode_escaped_quotes_are_decoded_before_redaction(text, tail, as_key):
    # The raw pass would redact only the first word and drop the key, leaving the rest.
    sink = MemorySink()
    AuditLogger(sink).log("tool_result", result={text: 1} if as_key else text)
    assert tail not in json.dumps(sink.records)


@pytest.mark.parametrize(
    "text", ["mysql --password=P@ss\\tw0rdXyz9 db", "PGPASSWORD='Abcd\\'w0rdXyz9' psql"]
)
def test_a_literal_backslash_in_a_value_does_not_split_it(text):
    # Read decoded, \t or \' would end the value early: the raw reading still covers it.
    sink = MemorySink()
    AuditLogger(sink).log("tool_result", result=text)
    assert "w0rdXyz9" not in json.dumps(sink.records)


@pytest.mark.parametrize(
    ("obj", "tail"),
    [
        # PHP's json_encode writes every "/" as "\/".
        ({"dsn": "redis://:Sup3rS3cret@10.0.0.5:6379/0"}, "Sup3rS3cret"),
        ({"dsn": "postgres://admin:S3cr3tP4ss@db:5432/app"}, "S3cr3tP4ss"),
        ("use token Bearer ya29.a0AfH6SMB/x9Qw+kTail0Zp", "kTail0Zp"),
        ("Authorization: Bearer abc/def+ghi/jklSecretTail", "jklSecretTail"),
        ({"note": "line\fBearer abc/def+ghi/jklSecretTail\b"}, "jklSecretTail"),
    ],
)
@pytest.mark.parametrize("as_key", [False, True])
def test_slash_escaped_json_is_decoded_before_redaction(obj, tail, as_key):
    text = json.dumps(obj).replace("/", "\\/")
    sink = MemorySink()
    AuditLogger(sink).log("tool_result", result={text: 1} if as_key else text)
    assert tail not in json.dumps(sink.records)


_DIGEST = (
    'Digest username="bob", realm="api", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", '
    'uri="/x", qop=auth, nc=00000001, cnonce="0a4f113b", '
    'response="6629fae49393a05397450978507c4ef1"'
)
_DIGEST_PARTS = ("bob", "dcd98b71", "0a4f113b", "6629fae4", "00000001")


@pytest.mark.parametrize(
    "text",
    [
        f"> Authorization: {_DIGEST}",  # curl -v trace
        f"curl --digest -H 'Authorization: {_DIGEST}' https://example.test",
        f"curl --header 'Proxy-Authorization: {_DIGEST}' https://example.test",
        f"Proxy-Authorization: {_DIGEST}",
        # OAuth 1.0, and any other scheme written as auth-params.
        'Authorization: OAuth oauth_consumer_key="ck", oauth_signature="Zq7sig%3D"',
        'Authorization: username="bob", response="6629fae49393a05397450978507c4ef1"',
        'Authorization: Digest username="bob", response="6629fae4',  # cut off mid-value
        # RFC 7235 allows blanks around "=".
        'Authorization: Digest username = "bob", response = "6629fae49393a05397450978507c4ef1"',
        "curl -H 'Authorization: Digest username = \"bob\", response =6629fae4' x",
        # The server's rspauth is derived from the password like the response.
        '< Authentication-Info: rspauth="6629fae4", cnonce="0a4f113b", nc=00000001, qop=auth',
        'Proxy-Authentication-Info: qop=auth, rspauth="6629fae4", cnonce="0a4f113b"',
    ],
)
def test_auth_param_credentials_are_redacted_whole(text):
    # The credential class stopped at the first quote: only "username=" was redacted.
    redacted, findings = redact_text(text)
    assert findings
    assert not any(part in redacted for part in (*_DIGEST_PARTS, "Zq7sig"))
    assert redact_text(redacted)[0] == redacted  # idempotent


def test_digest_header_in_a_logged_command_is_redacted():
    sink = MemorySink()
    command = f"curl --digest -H 'Authorization: {_DIGEST}' https://example.test"
    AuditLogger(sink).log("tool_request", arguments={"command": command})
    trace = json.dumps({"stdout": f"> Authorization: {_DIGEST}\n< HTTP/1.1 200 OK"})
    AuditLogger(sink).log("tool_result", result=trace)
    logged = json.dumps(sink.records)
    assert not any(part in logged for part in _DIGEST_PARTS)
    assert "200 OK" in logged  # the header value ends at the line, not the record
