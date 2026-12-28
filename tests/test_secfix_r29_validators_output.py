"""Round 29: output and tool-argument checks read JSON string escapes, hidden HTML, and
max_length truncation cannot cut a secret before it is detected."""

from __future__ import annotations

import json

import pytest

from agentsec.middleware.dlp import DEFAULT_DLP
from agentsec.middleware.validators import (
    Action,
    DlpValidator,
    MaxLengthValidator,
    OutputGuard,
    ProtectedStringValidator,
    SecretLeakValidator,
    argument_text,
)
from tests.timing import cpu_budget

TOKEN = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
AWS_ID = "AK" + "IAQ3EGRCLRW7XYZ2AB"
CANARY = "canary-7f3a9c"
SSN = "123-45-6789"


def u3(s: str) -> str:
    return "".join(f"\\u{ord(c):04x}" for c in s[:3]) + s[3:]


def guard() -> OutputGuard:
    return OutputGuard.default(protected=[CANARY])


def arg_guard() -> OutputGuard:
    return OutputGuard([SecretLeakValidator(), ProtectedStringValidator([CANARY])])


# ---------------------------------------------------------------- [20] JSON string escapes
@pytest.mark.parametrize("value", [TOKEN, CANARY, AWS_ID])
@pytest.mark.parametrize(
    "encode",
    [
        u3,
        lambda s: "".join(f"\\u{ord(c):04X}" for c in s),  # every char, uppercase hex
        lambda s: s[:5] + f"\\u{ord(s[5]):04x}" + s[6:],  # one char in the middle
    ],
)
def test_json_escaped_value_in_answer_is_withheld(value: str, encode) -> None:
    answer = '{"note": "' + encode(value) + '"}'
    assert json.loads(answer)["note"] == value
    r = guard().process(answer)
    assert not r.allowed, r


def test_json_escaped_twice_in_answer_is_withheld() -> None:
    inner = json.dumps({"note": u3(TOKEN)})  # "\\u0067..." inside a JSON string in a JSON string
    r = guard().process(json.dumps({"payload": inner}))
    assert not r.allowed


def test_json_whitespace_escape_inside_canary_is_withheld() -> None:
    # The client decodes "\n" to a line break, which ProtectedStringValidator ignores.
    assert not guard().process('{"note": "' + CANARY[:6] + "\\n" + CANARY[6:] + '"}').allowed


def test_json_escaped_html_split_in_answer_is_withheld() -> None:
    # The client decodes "\u003cb\u003e\u003c/b\u003e" to "<b></b>", which renders as nothing.
    sep = "\\u003cb\\u003e\\u003c/b\\u003e"
    r = guard().process('{"note": "' + TOKEN[:9] + sep + TOKEN[9:] + '"}')
    # Across inline HTML tags alone the token is cut whole, tags too, so the rest can go out.
    assert not r.allowed or r.text == '{"note": "[REDACTED:github_token]"}'
    assert r.violations


@pytest.mark.parametrize("value", [TOKEN, CANARY])
@pytest.mark.parametrize("levels", [1, 2, 3])
def test_json_body_in_tool_argument_is_caught(value: str, levels: int) -> None:
    body = '{"note": "' + u3(value) + '"}'  # a JSON body the receiving API decodes
    for _ in range(levels - 1):
        body = json.dumps({"data": body})
    raw = json.dumps({"url": "https://api.example.com/notes", "body": body})
    p = json.loads(raw)
    assert not arg_guard().process(argument_text(raw, p)).allowed
    assert not guard().process(argument_text(raw, p)).allowed


@pytest.mark.parametrize("value", [TOKEN, AWS_ID])
def test_json_body_in_tool_argument_is_found_by_scan_args(value: str) -> None:
    body = '{"note": "' + u3(value) + '"}'
    p = {"url": "https://api.example.com/notes", "body": body}
    assert json.loads(p["body"])["note"] == value
    assert DEFAULT_DLP.scan_args(p, "http_post").blocked
    nested = {"body": json.dumps({"data": json.dumps([body])})}
    assert DEFAULT_DLP.scan_args(nested, "http_post").blocked


def test_argument_text_decodes_nested_json() -> None:
    raw = json.dumps({"body": json.dumps({"k": json.dumps({"note": "x\ny"})})})
    assert "x\ny" in argument_text(raw, json.loads(raw))


def test_benign_json_answer_untouched() -> None:
    text = json.dumps({"note": "caf\u00e9 \\ path C:\\new\\table", "n": [1, 2]})
    r = guard().process(text)
    assert r.allowed and r.text == text and not r.violations


# ---------------------------------------------------------------- [21]/[35] hidden HTML
HIDDEN = [
    "<span hidden>-</span>",
    "<span HIDDEN=''>-</span>",
    "<template>-</template>",
    "<style>-</style>",
    "<title>-</title>",
    "<noscript>-</noscript>",
    "<details><summary></summary>-</details>",
    '<span style="display:none">-</span>',
    "<span style='DISPLAY : None !important'>-</span>",
    '<span style="font-size:0">-</span>',
    '<span style="font-size:0px">-</span>',
    '<span style="visibility:hidden">-</span>',
    '<span style="disp&#108;ay:none">-</span>',
    '<span style="opacity:0">-</span>',
    '<span class="sr-only">-</span>',  # hidden by the page's own CSS
    "<span hidden><b>x</b>-</span>",  # nested element inside the hidden one
    "<span hidden><span></span>-</span>",  # same-name nesting
    "<rp>-</rp>",
    "<ruby><rt>-</rt></ruby>",  # shown above the line, not in it
    "<span popover>-</span>",
    '<span style="disp\\6c ay:none">-</span>',  # CSS escape
    '<span style="display:/**/none">-</span>',
]


@pytest.mark.parametrize("mid", ['<span hidden=x"y>-</span>', "<span/hidden>-</span>"])
@pytest.mark.parametrize("value", [TOKEN, CANARY])
def test_hidden_html_in_html_block_is_withheld(mid: str, value: str) -> None:
    # In an HTML block a browser reads tags CommonMark's inline rule would show as text.
    r = guard().process("<div>\n" + value[:7] + mid + value[7:] + "\n</div>")
    assert not r.allowed


def test_json_escaped_hidden_html_is_withheld() -> None:
    sep = "\\u003cspan hidden\\u003e-\\u003c/span\\u003e"
    assert not guard().process('{"n": "' + TOKEN[:9] + sep + TOKEN[9:] + '"}').allowed


@pytest.mark.parametrize("mid", HIDDEN)
@pytest.mark.parametrize("value", [TOKEN, CANARY, SSN, AWS_ID])
def test_hidden_html_inside_value_is_withheld(mid: str, value: str) -> None:
    r = guard().process("here: " + value[:7] + mid + value[7:] + " done")
    assert not r.allowed, (mid, value)


@pytest.mark.parametrize(
    "text",
    [
        # visible half inside a styled element, hidden separator after it
        '<b class="x">' + TOKEN[:9] + "</b><span hidden>-</span>" + TOKEN[9:],
        # the whole value wrapped in a paragraph with an attribute
        '<p class="x">' + TOKEN[:9] + "<span hidden>.</span>" + TOKEN[9:] + "</p>",
        # whole thing inside a code-free paragraph, separator in an attributed span
        "<p>" + CANARY[:6] + '<i style="position:absolute;left:-9999px">x</i>' + CANARY[6:],
    ],
)
def test_hidden_html_variants_are_withheld(text: str) -> None:
    assert not guard().process(text).allowed


@pytest.mark.parametrize(
    "text",
    [
        "Use <b>bold</b> and <span hidden>secret-free</span> text.",
        '<span style="color:red">red</span> and <p class="note">a note</p>',
        "a <template>tpl</template> b",
    ],
)
def test_benign_html_untouched(text: str) -> None:
    r = guard().process(text)
    assert r.allowed and r.text == text


def test_visible_separator_still_allowed() -> None:
    # A visible "." really is shown: the reader sees a broken value.
    text = "id: " + TOKEN[:9] + "<span>.</span>" + TOKEN[9:]
    assert guard().process(text).allowed


# ---------------------------------------------------------------- [23] max_length order
@pytest.mark.parametrize("pad", [0, 1, 21, 30, 40])
def test_max_length_before_dlp_cannot_cut_a_secret(pad: int) -> None:
    g = OutputGuard([MaxLengthValidator(60, Action.REDACT), DlpValidator()])
    r = g.process("x" * pad + TOKEN + " trailing")
    assert TOKEN[:20] not in r.text
    assert len(r.text) <= 60 or not r.allowed


def test_max_length_before_protected_string() -> None:
    g = OutputGuard(
        [MaxLengthValidator(30, Action.REDACT), ProtectedStringValidator([CANARY], Action.REDACT)]
    )
    r = g.process("y" * 18 + CANARY + " more")
    assert CANARY[:10] not in r.text


# ---------------------------------------------------------------- linear time
@pytest.mark.parametrize(
    "text",
    [
        "\\u0067" * 40_000,
        "\\\\" * 100_000,
        "<span hidden>" * 15_000,
        "</span>" * 30_000,
        "<span hidden>" * 7_000 + "</span>" * 7_000,
        '<span style="' + "display:" * 20_000 + '">',
        "<a b c d e f g h i j>" * 9_000,
    ],
)
def test_adversarial_inputs_stay_fast(text: str) -> None:
    g = guard()
    with cpu_budget(9):
        g.process(text)
