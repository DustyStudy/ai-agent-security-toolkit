"""r30: escaped secrets split across content parts, deep pydantic results, labels hidden by
invisible or fullwidth characters, object values under a label in non-strict text, and
surrogate-pair escapes (outbound DLP, audit log)."""

from __future__ import annotations

import copy
import json
import time

import pytest

from agentsec.middleware import audit
from agentsec.middleware.audit import AuditLogger, MemorySink
from agentsec.middleware.validators import OutputGuard
from tests.timing import BUDGET_SCALE

from .test_gateway import call
from .test_gateway_outbound import app_for

GH = "gh" + "p_" + "".join(chr(97 + i % 26) for i in range(26)) + "0123456789"
DB = "postgres" + "://app:S3cretPassw0rd@db.internal:5432/app"
PHP = DB.replace("/", "\\/")
AWS = "AKIA" + "IOSF" + "ODNN7" + "EXAMPLF"
SSN = "219099999"
S = "S3cr3tV4lue9A"
MATH_A = "\U0001d400"  # NFKC-folds to "A"
PAIR = json.dumps({"q": MATH_A + AWS[1:]})  # "\\ud835\\udc00KIA...": a surrogate-pair escape


def u(text):
    return "".join(f"\\u{ord(c):04x}" for c in text)


def body(content):
    return {
        "model": "local",
        "messages": [
            {"role": "user", "content": "a"},
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "id": "c1",
                        "type": "function",
                        "function": {"name": "search", "arguments": '{"q": "x"}'},
                    }
                ],
            },
            {"role": "tool", "tool_call_id": "c1", "content": content},
        ],
    }


def parts(*texts):
    return [{"type": "text", "text": t} for t in texts]


# ------------------------------------------------------- [5] escaped and split across parts

SPLIT = {
    "u_escaped": parts(u(GH)[:60], u(GH)[60:]),
    "u_escaped_three": parts(u(GH)[:30], u(GH)[30:90], u(GH)[90:]),
    "php_slash": parts("conn " + PHP[:14], PHP[14:]),
    "split_in_escape": parts(u(GH)[:63], u(GH)[63:]),  # cuts a \\u escape in two
    "double_escaped": parts(u(GH).replace("\\", "\\\\")[:70], u(GH).replace("\\", "\\\\")[70:]),
    "surrogate_pair_split": parts(PAIR[:13], PAIR[13:]),  # between the two halves of the pair
}


@pytest.mark.parametrize("mode", ["block", "redact"])
@pytest.mark.parametrize("case", SPLIT)
def test_escaped_secret_split_across_parts_is_blocked(tmp_path, mode, case):
    app, up, sink = app_for(tmp_path, mode)
    status, _ = call(app, body=body(copy.deepcopy(SPLIT[case])))
    assert status == 400 and up.requests == []


@pytest.mark.parametrize("mode", ["block", "redact"])
def test_escaped_parts_with_nothing_secret_still_pass(tmp_path, mode):
    app, up, _ = app_for(tmp_path, mode)
    status, _ = call(app, body=body(parts('{"path": "a\\/b"', ', "n": "caf\\u00e9"}')))
    assert status == 200 and len(up.requests) == 1


def test_escaped_secret_whole_in_one_part_redacts_not_blocks_twice(tmp_path):
    # A raw secret in one part is redacted in place there; an escape elsewhere must not turn
    # the same match on the decoded join into a block.
    app, up, _ = app_for(tmp_path, "redact")
    status, _ = call(app, body=body(parts("key " + GH, " path a\\/b")))
    assert status == 200 and GH not in json.dumps(up.requests)


# ----------------------------------------------------------- [37] surrogate-pair escapes


def test_surrogate_pair_escape_is_decoded_as_one_character():
    m = audit._REPR_ESCAPE.search("\\ud835\\udc00")
    assert m and audit._unescape(m) == MATH_A
    lone = audit._REPR_ESCAPE.search("\\ud835x")
    assert lone and audit._unescape(lone) == "\\ud835"  # a lone surrogate stays as written
    upper = audit._REPR_ESCAPE.search("\\uD835\\uDC00")
    assert upper and audit._unescape(upper) == MATH_A
    assert audit._decode_map("\\ud835\\udc00K") == [0] * 12 + [1, 2]


@pytest.mark.parametrize("mode", ["block", "redact"])
def test_surrogate_pair_escaped_key_in_tool_args_is_blocked(tmp_path, mode):
    args = json.dumps({"q": MATH_A + AWS[1:]})
    assert "\\ud835\\udc00" in args
    app, up, _ = app_for(tmp_path, mode)
    b = body("ok")
    b["messages"][1]["tool_calls"][0]["function"]["arguments"] = args
    status, _ = call(app, body=b)
    assert status == 400 and up.requests == []


def test_surrogate_pair_escaped_key_is_redacted_in_the_audit_log():
    sink = MemorySink()
    AuditLogger(sink, log_content=True).log("tool_result", text=json.dumps({"k": MATH_A + AWS[1:]}))
    assert "KIAIOSF" not in json.dumps(sink.records)


def test_surrogate_pair_escaped_key_in_an_answer_is_withheld():
    answer = json.dumps({"k": MATH_A + AWS[1:]})
    assert "KIAIOSF" not in OutputGuard.default().process(answer).text


# ------------------------------------------------------------ [20] deep pydantic results


def _deep(n):
    d = {}
    for _ in range(n):
        d = {"a": d}
    return d


@pytest.mark.parametrize("pad", [0, 120, 190])
def test_deep_pydantic_result_is_still_redacted_as_data(pad):
    types = pytest.importorskip("mcp.types")
    sc = {"appsecret": {"v": S}, "taxpayerId": {"n": SSN}, "h": [["Authorization", S]]}
    sc["pad"] = _deep(pad)
    res = types.CallToolResult.model_validate_json(
        json.dumps({"content": [{"type": "text", "text": "ok"}], "structuredContent": sc})
    )
    sink = MemorySink()
    AuditLogger(sink).log("tool_result", result=res)
    dumped = json.dumps(sink.records)
    assert S not in dumped and SSN not in dumped
    assert "CallToolResult(" not in dumped  # never its repr


def test_unserializable_pydantic_model_is_never_logged_as_repr():
    pydantic = pytest.importorskip("pydantic")

    class Boom(pydantic.BaseModel):
        password: str

        def model_dump(self, **kw):
            raise ValueError("no")

    sink = MemorySink()
    AuditLogger(sink).log("tool_result", result=Boom(password=S))
    assert S not in json.dumps(sink.records)


# ------------------------------------- [21] invisible, combining, fullwidth chars in labels

HIDDEN = {
    "zw_taxpayer": ({"t\u200baxpayerId": SSN}, SSN),
    "zw_appsecret": ({"apps\u200becret": S}, S),
    "fullwidth_auth_pair": ({"headers": [["ａｕｔｈ", S]]}, S),
    "zw_auth": ({"a\u200buth": S}, S),
    "hyphen_appsecret": ({"apps-ecret": S}, S),
    "hyphen_taxpayer": ({"t-axpayerId": SSN}, SSN),
    "combining_ssn": ({"śsn": SSN}, SSN),
    "math_bold_token": ({"\U0001d42d\U0001d428\U0001d424\U0001d41e\U0001d427": S}, S),
}


@pytest.mark.parametrize("case", HIDDEN)
def test_hidden_label_in_json_text_still_redacts(case):
    data, value = HIDDEN[case]
    text = json.dumps(data, ensure_ascii=False)
    sink = MemorySink()
    AuditLogger(sink, log_content=True).log("prompt", content=text)
    assert value not in json.dumps(sink.records, ensure_ascii=False)


@pytest.mark.parametrize("case", HIDDEN)
def test_hidden_label_in_non_strict_text_still_redacts(case):
    data, value = HIDDEN[case]
    text = json.dumps(data, ensure_ascii=False)[:-1] + ",}"  # a trailing comma: not strict JSON
    sink = MemorySink()
    AuditLogger(sink, log_content=True).log("prompt", content=text)
    assert value not in json.dumps(sink.records, ensure_ascii=False)


# ------------------------------------------- [22] object under a label in non-strict text

OBJECT = {
    "repr_auth": (str({"auth": {"u": S}}), S),
    "trailing_comma": ('{"auth": {"u": "' + S + '"},}', S),
    "cut_off": ('{"auth": {"u": "' + S + '"}, "user": "bob"', S),
    "repr_tax_id": (str({"tax_id": {"v": SSN}}), SSN),
    "trailing_comma_tax": ('{"tax_id": {"v": "' + SSN + '"},}', SSN),
    "dataclass_token": ("Conn(host='db', token={'value': '" + S + "'})", S),
    "dataclass_ssn": ("Conn(host='db', taxpayerId={'value': '" + SSN + "'})", SSN),
    "nested_deeper": (str({"auth": {"a": {"b": S}, "c": "x"}}) + ",", S),
    "brace_in_string": ("{'auth': {'u': 'a}b " + S + "'}}", S),
    "pretty_printed": ('{\n  "auth": {\n    "u": "' + S + '"\n  },\n}', S),
    "pretty_tax": ('{\n  "taxpayerId": {\n    "n": "' + SSN + '"\n  },\n}', SSN),
    "unclosed": ("{'auth': {'u': '" + S, S),
    "cred_in_ssn_object": (str({"tax_id": {"password": {"x": S}}}) + ",", S),
    "nested_call_ssn": ("Conn(host='db', taxpayerId=Inner(value='" + SSN + "'))", SSN),
    "nested_list_ssn": ("Conn(host='db', taxpayerId=[['" + SSN + "']])", SSN),
    "nested_list_auth": (str({"auth": [["u", S]]}) + ",", S),
}


@pytest.mark.parametrize("case", OBJECT)
def test_object_under_a_label_in_non_strict_text_is_redacted(case):
    text, value = OBJECT[case]
    sink = MemorySink()
    AuditLogger(sink, log_content=True).log("prompt", content=text)
    assert value not in json.dumps(sink.records)


def test_non_label_object_and_later_fields_are_kept():
    text = str({"meta": {"a": 1}, "user": "bob", "auth": {"u": S}})
    out = audit._relabel_json(text)
    assert "'meta': {'a': 1}" in out and "'user': 'bob'" in out and S not in out
    # Under an SSN label only SSN-shaped values go; the rest of the object stays.
    out = audit._relabel_json(str({"taxpayerId": {"n": SSN, "note": "Ann"}}))
    assert SSN not in out and "'note': 'Ann'" in out


# ---------------------------------------------------------------------- linear time


@pytest.mark.parametrize(
    "text",
    [
        "'auth': {" * 25_000,
        "'tax_id': {" * 20_000,
        "{'a': {" * 30_000,
        "'auth': {'u': '" + "\\'" * 100_000,
        "\\ud835" * 40_000,
        "\\ud835\\udc00" * 20_000,
        "a\u200b" * 100_000,
    ],
)
def test_relabel_and_decode_stay_linear(text):
    # CPU time of this thread, not wall time: a loaded CI runner must not decide it, and
    # quadratic cost at this size still takes far longer.
    start = time.thread_time()
    audit._relabel_json(text)
    audit._text_relabelled(text)
    audit._REPR_ESCAPE.sub(audit._unescape, text)
    assert time.thread_time() - start < 2.0 * BUDGET_SCALE
