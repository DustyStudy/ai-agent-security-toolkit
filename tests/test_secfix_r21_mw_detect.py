"""Regressions for the round-21 middleware detection review: a header or credential value given
as a JSON/JS list, and a header key closed by a backslash-escaped quote (JSON inside a string)."""

from __future__ import annotations

import json

import pytest

from agentsec.middleware import AuditLogger, MemorySink
from agentsec.middleware.dlp import DEFAULT_DLP
from agentsec.middleware.redact import redact_text
from agentsec.middleware.validators import DlpValidator, OutputGuard
from tests.timing import cpu_budget

_B64 = "YWRtaW46UzNjcjN0UGFzcw=="
_SID = "q8x2k9fj3l"
_RESP = "6629fae49393a05397450978507c4ef1"
_DIGEST = f'Digest username="bob", realm="r", response="{_RESP}"'


def _assert_hidden(text: str, *secrets: str) -> None:
    for raw in (False, True):
        redacted, findings = redact_text(text, raw=raw)
        assert findings, text
        for s in secrets:
            assert s not in redacted, redacted
    for surface in ("output", "tool_results"):
        scanned = DEFAULT_DLP.scan(text, surface).text
        for s in secrets:
            assert s not in scanned, (surface, scanned)
    assert DEFAULT_DLP.scan(text, "upstream").action == "monitor"  # its default mode
    result = OutputGuard.default().process(text)
    for s in secrets:
        assert s not in result.text, result.text
    sink = MemorySink()
    AuditLogger(sink).log("tool_result", result=text)
    # Only the logged data: session_id and hashes are random hex and can contain a short secret.
    logged = str([r["data"] for r in sink.records])
    for s in secrets:
        assert s not in logged, sink.records


@pytest.mark.parametrize(
    ("text", "secrets"),
    [
        # Go's json.Marshal(http.Header)
        (f'{{"Authorization":["Basic {_B64}"],"Cookie":["sessionid={_SID}"]}}', (_B64, _SID)),
        ('{"password":["hunter2abc"],"api_key":["zz9QxkLmw2"]}', ("hunter2abc", "zz9QxkLmw2")),
        # Node's console.log(res.headers), one line and wrapped, with several values.
        (f"{{ 'set-cookie': [ 'sessionid={_SID}; Path=/' ] }}", (_SID,)),
        (
            f"{{\n  'set-cookie': [\n    'sessionid={_SID}; Path=/; HttpOnly',\n"
            "    'csrftoken=zq81mnb4xk; Path=/'\n  ]\n}",
            (_SID, "zq81mnb4xk"),
        ),
        (f'{{"Authorization":["Bearer abc12", "Basic {_B64}"]}}', ("abc12", _B64)),
        (f'{{"Proxy-Authorization": ["Digest response=\\"{_SID}\\""]}}', (_SID,)),
        ('{"password": ["it\'s-qx\\"zv9k"]}', ("it's-qx", "zv9k")),
        # The list inside a JSON string.
        (f'{{"m":"{{\\"Cookie\\":[\\"sessionid={_SID}\\"]}}"}}', (_SID,)),
        # Escaped header keys (JSON in a JSON string): round 21, finding 2.
        (
            f'{{"message":"{{\\"headers\\":{{\\"Authorization\\":\\"Basic {_B64}\\",'
            f'\\"Cookie\\":\\"sessionid={_SID}\\"}}}}"}}',
            (_B64, _SID),
        ),
        ('{\\"Authorization\\":\\"Bearer abcdefghij12345\\"}', ("abcdefghij12345",)),
        ('{\\"Authorization\\":\\"Token abc123\\"}', ("abc123",)),
        ('{\\"Authorization\\":\\"abcdefghij12345xyz\\"}', ("abcdefghij12345xyz",)),
        ('{\\"Authentication-Info\\":\\"rspauth=d2f3a1\\"}', ("d2f3a1",)),
        ('{\\"Set-Cookie\\":\\"sessionid=q8x2k9fj3l; Path=/\\"}', (_SID,)),
        ('"cmd": "curl -H \\"Authorization: Bearer abc12\\" https://x"', ("abc12",)),
        (f'headers["Authorization"] = "Basic {_B64}"', (_B64,)),
        # Quoted auth-params in escaped quotes: the password-derived response goes too.
        (json.dumps({"Authorization": _DIGEST}), ("bob", _RESP)),
        (json.dumps({"m": json.dumps({"Authorization": _DIGEST})}), ("bob", _RESP)),
        (json.dumps({"m": json.dumps({"Authorization": [_DIGEST]})}), ("bob", _RESP)),
        # Go's fmt.Println(http.Header).
        (f"map[Authorization:[Basic {_B64}] Cookie:[sessionid={_SID}]]", (_B64, _SID)),
        ("map[Authorization:[Bearer abcdefghij123] Accept:[*/*]]", ("abcdefghij123",)),
        # Node's util.inspect switches to double quotes for a value with a single quote.
        (f"{{ 'set-cookie': [ 'sessionid={_SID}', \"csrf=it's9zzzz\" ] }}", (_SID, "9zzzz")),
    ],
)
def test_list_values_and_escaped_header_keys_are_caught(text, secrets):
    _assert_hidden(text, *secrets)


@pytest.mark.parametrize(
    "value",
    [
        {"Authorization": _DIGEST, "Host": "x"},
        {"m": json.dumps({"Authorization": _DIGEST, "Host": "x"})},
        {"m": json.dumps({"headers": {"Authorization": f"Basic {_B64}", "Host": "x"}})},
        {"m": json.dumps({"Authorization": "Bearer YWRtaW46cGFzczE=", "Host": "x"})},
        {"Authorization": "Basic YWRtaW46cGFzczE=", "Host": "x"},
    ],
)
def test_redacted_json_stays_parseable(value):
    text = json.dumps(value)
    for out in (DEFAULT_DLP.scan(text, "output").text, OutputGuard.default().process(text).text):
        assert "REDACTED" in out
        assert json.loads(out)


def test_gateway_mcp_screen_input_is_caught():
    # mcp.py _screen scans the result's strings joined plus json.dumps of the dump.
    dump = {
        "structuredContent": {
            "request": {
                "headers": {"Authorization": [f"Basic {_B64}"], "Cookie": [f"sessionid={_SID}"]}
            }
        }
    }
    text = f"Authorization\nBasic {_B64}\nCookie\nsessionid={_SID}\n" + json.dumps(dump)
    result = OutputGuard([DlpValidator(DEFAULT_DLP, "tool_results")]).process(text)
    assert result.violations
    assert _B64 not in result.text.split("\n", 4)[4]
    assert _SID not in result.text.split("\n", 4)[4]


def test_list_redaction_keeps_the_brackets_and_is_idempotent():
    text = '{"Cookie":["sid=abc123def", "csrf=zz9QxkLmw2"], "user": ["app"]}'
    redacted, _ = redact_text(text)
    assert redacted == '{"Cookie":["[REDACTED:cookie_header]"], "user": ["app"]}'
    assert redact_text(redacted) == (redacted, [])
    redacted, _ = redact_text('{"password": ["hunter2abc"]}')
    assert redacted == '{"password": ["[REDACTED:password_assignment]"]}'
    assert redact_text(redacted) == (redacted, [])


@pytest.mark.parametrize(
    "text",
    [
        '{"authorization": ["read", "write"]}',  # a role list, not a credential
        '{"Cookie": ["oatmeal"]}',
        '{"passwords": ["a"]}',
        "Authorization: [REDACTED:basic_auth]",
        '{"token": [1, 2, 3]}',
    ],
)
def test_lists_that_are_not_credentials_stay(text):
    assert redact_text(text) == (text, [])


def test_list_values_stay_fast():
    for text in (
        'password=["' * 20_000,
        "password=['x " * 20_000,
        '"Cookie":["a=' + "b" * 200_000,
        '"Authorization":["Basic x", "' * 20_000,
        '\\"Authorization\\":\\"' * 20_000,
        'Authorization: Digest a=\\"b\\", ' * 20_000,
        '"set-cookie": [\'a=b\', "c=d", ' * 20_000,
        "Authorization:[" * 20_000,
    ):
        with cpu_budget(8, text[:40]):
            redact_text(text, max_scan_chars=len(text), raw=True)
