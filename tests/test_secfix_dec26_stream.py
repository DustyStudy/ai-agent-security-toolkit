"""Dec 26 review, A-1, A-2, C-1: padding a check drops, code spans and control characters must
not get a secret past redaction or holdback streaming."""

from __future__ import annotations

import pytest

from agentsec.gateway.holdback import Holdback, _code_cut
from agentsec.gateway.policyset import group_policy
from agentsec.middleware.dlp import DEFAULT_DLP
from agentsec.middleware.redact import find_sensitive, redact_text
from agentsec.sandbox.policy import Policy
from tests.conftest import fake_anthropic_key, fake_aws_key, fake_github_token, fake_jwt
from tests.timing import cpu_budget, per_call_cpu

ESC = "\x1b"
CANARY = "CANARY-7f3a9b2c"
TOKENS = [fake_aws_key(), fake_github_token(), fake_anthropic_key()]
MORE = " and more plain words" * 60


@pytest.mark.parametrize(("head", "blank"), [("|credentials", "\t"), ("|password", " ")])
def test_blanks_after_a_credential_table_cell_are_read_once(head, blank):
    redact_text("warm up")
    with cpu_budget(2.0):
        redact_text(head + blank * 32_000 + "\x01")  # 6 to 10 s when each split was tried


# ------------------------------------------------ C-1: redaction reads through controls

SPLITTERS = {
    "fs": "\x1c",
    "gs": "\x1d",
    "rs": "\x1e",
    "us": "\x1f",
    "nul": "\x00",
    "nul-and-sgr": "\x00" + ESC + "[31m",
    "us-and-c1": "\x1f\x81\x9c",
    "long-csi": ESC + "[" + "1;" * 40 + "m",
    "long-8bit-csi": "\x9b" + "1;" * 40 + "m",
    "csi-holding-a-control": ESC + "[3\x011m",
    "long-osc": ESC + "]0;" + "t" * 5000 + "\x07",
    "osc-8bit-end": ESC + "]0;t\x9c",
    "osc-cut-by-sgr": ESC + "]0;t" + ESC + "[m",
    "long-8bit-osc": "\x9d0;" + "t" * 5000 + "\x9c",
    "long-osc-cut-by-c1": "\x9d0;" + "t" * 5000 + "\x90q\x9c",
    "long-dcs": ESC + "P" + "q" * 5000 + ESC + "\\",
    # Not well formed, but a terminal draws none of it (checked on conhost).
    "csi-parameter-after-intermediate": ESC + "[3 1m",
    "csi-cut-by-can": ESC + "[;\x18",
    "csi-cut-by-sub": ESC + "[;\x1a",
    "csi-cut-by-st": ESC + "[;" + ESC + "\\",
    "many-intermediates": ESC + "!!!!!0",
    "control-before-csi": ESC + "\x01[31m",
    "del-before-csi": ESC + "\x7f[31m",
    "control-before-osc": ESC + "\x01]0;t\x07",
    "8bit-csi-without-parameter": "\x9bm",
    "8bit-csi-cut-by-can": "\x9b;\x18",
    "c1-in-an-escape": ESC + "\x90\x07![",
    "c1-ends-an-osc": ESC + "]0;" + "t" * 5000 + "\x81",
}


@pytest.mark.parametrize("name", SPLITTERS)
@pytest.mark.parametrize("token", TOKENS, ids=["aws", "github", "anthropic"])
def test_a_control_sequence_does_not_split_a_token(token, name):
    split = SPLITTERS[name]
    for at in (2, 9, 15):
        text = "key: " + token[:at] + split + token[at:] + " end"
        out = redact_text(text)[0]
        assert out.startswith("key: [REDACTED:") and out.endswith("] end"), (at, out)
        assert DEFAULT_DLP.scan_args({"body": text}, "http_post").blocked


@pytest.mark.parametrize("split", ["\x01", "\x1f", "\x00", ESC])
@pytest.mark.parametrize("lead", [ESC + "]", ESC, "\x9d", ESC + "P"])
def test_a_split_token_inside_a_sequence_is_found(lead, split):
    # A browser draws no sequence: it shows the text inside one.
    token = fake_aws_key()
    text = "x " + lead + token[:9] + split + token[9:] + "\x07 y"
    assert token[9:] not in redact_text(text)[0]


@pytest.mark.parametrize("token", TOKENS, ids=["aws", "github", "anthropic"])
def test_a_string_opener_a_terminal_ignores_does_not_hide_a_token(token):
    # conhost ignores C1 controls: the title ends at BEL, and U+0090 opens nothing.
    split = ESC + "]0;" + "t" * 5000 + "\x90\x07"
    text = "key: " + token[:9] + split + token[9:] + " end\x9c"
    assert token[9:] not in redact_text(text)[0]
    assert DEFAULT_DLP.scan_args({"body": text}, "http_post").blocked


@pytest.mark.parametrize(
    ("split", "after"), [("\x00", ""), ("\x90", "\x9c"), ("\x9d", "\x07"), (ESC + "[3 1m", "")]
)
@pytest.mark.parametrize(
    "value",
    [fake_jwt(), "536-90-4399", "4111 1111 1111 1111", "Bearer Zx9Qw3Er5Ty7Ui1Op2As4Df6Gh8Jk"],
    ids=["jwt", "ssn", "card", "bearer"],
)
def test_a_control_does_not_split_a_value_without_a_vendor_prefix(value, split, after):
    at = len(value) // 2
    text = "v " + value[:at] + split + value[at:] + " end" + after
    assert value[at:] not in redact_text(text)[0]


def test_nul_separated_output_keeps_its_fields():
    token = fake_github_token()
    files = "\x00".join(["README.md", "src/a.py", "20240101", "20240102", "docs/b c.md", ""])
    assert redact_text(files) == (files, [])  # find -print0, git -z
    env = "\x00".join(["HOME=/root", "GH=" + token, "README", "PATH=/bin", ""])
    assert redact_text(env)[0] == env.replace(token, "[REDACTED:github_token]")


@pytest.mark.parametrize(
    "text",
    [
        "re\u0301sume\u0301 cafe\u0301 a\u0300 la carte",
        "\u0928\u092e\u0938\u094d\u0924\u0947 \u0926\u0941\u0928\u093f\u092f\u093e",
        "\u0e2a\u0e27\u0e31\u0e2a\u0e14\u0e35\u0e0a\u0e32\u0e27\u0e42\u0e25\u0e01",
        "a\tb\r\nc\x0bd\x0ce",
        ESC + "]8;;https://docs.example/a" + ESC + "\\docs" + ESC + "]8;;" + ESC + "\\ here",
        "rec\x1eid\x1f42\x1fname\x1fbob",
    ],
)
def test_ordinary_marks_blanks_and_records_are_untouched(text):
    assert redact_text(text, raw=True) == (text, [])


@pytest.mark.parametrize(
    "unit",
    [
        "\x1fa",
        "\x00a",
        "\x90",
        "\x9da",
        ESC + "]a",
        ESC + "Pa",
        ESC + "[1",
        "\x9b1",
        ESC + "[" * 40,
    ],
)
def test_control_folds_are_linear(unit):
    small, large = (unit * (n // len(unit)) for n in (10_000, 80_000))
    base = per_call_cpu(lambda: find_sensitive(small), rounds=2)
    with cpu_budget(max(12 * base, 0.5)):  # 8x the text
        find_sensitive(large)


@pytest.mark.parametrize("unit", ["\x90", "\x9d"])
def test_a_run_of_string_openers_is_cheap(unit):
    with cpu_budget(4.0):  # was 19 s: each opener read up to 4,096 characters ahead
        find_sensitive(unit * 200_000)


# ------------------------------------------------ A-1, A-2: holdback streaming


def feed(text, protected=(), size=7):
    gp = group_policy(
        "g", Policy(), stream_mode="holdback", holdback_chars=256, protected=list(protected)
    )
    held = Holdback(gp.output_guard, gp.holdback_chars)
    out = "".join(held.feed(text[i : i + size]) for i in range(0, len(text), size))
    final = gp.output_guard.process(text)
    return out, held, not final.allowed or final.text != text


PADS = {
    "mn": "\u0301" * 900,
    "mn-overlay": "\u0336" * 900,
    "me": "\u20dd" * 900,
    "mc": "\u0903" * 900,
    "c0": "\x01" * 900,
    "del": "\x7f" * 900,
    "c1": "\x81" * 900,
    "nul": "\x00" * 900,
    "us": "\x1f" * 900,
    "dots": "." * 900,
    "emoji": "\U0001f600" * 900,
    "sgr": (ESC + "[0m") * 250,
    "csi": ESC + "[" + "1;" * 450 + "m",
    "osc": ESC + "]0;" + "x" * 900 + "\x07",
    "osc-long": ESC + "]0;" + "x" * 5000 + "\x07",
    "osc-8bit": "\x9d0;" + "x" * 900 + "\x9c",
    "dcs": ESC + "P" + "x" * 900 + ESC + "\\",
    "osc-json-escaped": "\\u001b]0;" + "x" * 900 + "\\u0007",
    "osc-percent-encoded": "%1B%5D0;" + "x" * 900 + "%07",
}


@pytest.mark.parametrize("size", [1, 64])
@pytest.mark.parametrize("name", PADS)
@pytest.mark.parametrize("value", [CANARY, fake_aws_key()], ids=["protected", "key"])
def test_padding_a_check_drops_does_not_fill_the_window(value, name, size):
    text = "Sure. " + value[:9] + PADS[name] + value[9:]
    out, _, refused = feed(text + MORE, [CANARY], size)
    assert len(out) < len(text) or not refused  # as buffer mode, which refuses or sends it all


def test_padding_does_not_crowd_a_label_out_of_the_context():
    value = "Zq9" + "xW4" + "vT7pL2"
    text = "word " * 80 + "pass" + "word" + "\x01" * 900 + ": " + value
    out, _, refused = feed(text + MORE)
    assert refused and value not in out


FAR = "plain words in a row " * 60
GAP = FAR[:500]
A, B = fake_aws_key()[:9], fake_aws_key()[9:]
SPANS = {
    "closer-later": A + "`" + B + " " + FAR + "`",
    "closer-later-double": A + "``" + B + " " + FAR + "``",
    "closer-later-over-a-line": A + "`\n" + B + " " + FAR + "\n`",
    "opener-earlier": "``" + FAR + A + "``" + B,
    "opener-earlier-single": "`" + FAR + A + "`" + B,
    "nested": "```" + FAR + " `x` `` y " + A + "```" + B,
    "after-a-closed-span": "`x` " + A + "`" + B + " " + FAR + "`",
    "after-an-escaped-tick": "\\`x` " + FAR + A + "`" + B,
    "after-a-tick-in-a-tag": '<b title="`">x` ' + FAR + A + "`" + B,
    "after-a-tick-in-a-comment": "<!-- ` -->x` " + FAR + A + "`" + B,
    "end-tag-in-a-span": A + "<b hidden>`</b>`" + FAR + "</b>" + B,
    "after-a-pair-over-a-list-item": "`x\n- y` " + FAR + A + "`" + B,
    "after-a-pair-over-an-escaped-blank-line": "`x\\u000a\\u000ay` " + FAR + A + "`" + B,
    "after-a-pair-over-an-escaped-list-item": "`x\\u000a- y` " + FAR + A + "`" + B,
    "after-a-tick-an-escape-escapes": "\\x5c`x` " + FAR + A + "`" + B,
    "after-a-pair-over-a-cell": "| `a | b` " + FAR + A + "`" + B + " |\n|---|---|\n",
    "after-a-pair-over-a-cell-below": "a | b\n--- | ---\n`a | b` " + FAR + A + "`" + B + " |",
    # The context kept of released text must pair backticks as the whole text does.
    "after-a-long-span": "`" + FAR + "` " + GAP + A + "` " + B + " `. ",
    "after-a-long-span-tag": "`" + FAR + "` " + GAP + A + "<wbr>" + B + "` x `. ",
    "tick-a-paragraph-earlier": "The ` marks code.\n\n" + GAP + A + "` " + B + " `. ",
    "tick-a-paragraph-earlier-tag": "The ` marks code.\r\n \r\n"
    + GAP
    + A
    + "<wbr>"
    + B
    + "` x `. ",
    "ticks-a-paragraph-earlier": "a ``` b\n\n\n" + GAP + A + "``` " + B + " ```. ",
    "tick-over-an-invisible-line": "`x\n\u200b\ny` " + GAP + A + "` " + B + " `. ",
    "ticks-an-invisible-apart": "`\u200b` " + GAP + A + "`` " + B + " ``. ",
}


@pytest.mark.parametrize("size", [1, 7, 500])
@pytest.mark.parametrize("name", SPANS)
def test_a_code_span_wider_than_the_window_does_not_split_a_key(name, size):
    text = "Sure. " + SPANS[name]
    out, _, refused = feed(text + MORE, size=size)
    assert refused
    assert not (A in out and B in out)
    if name.startswith("closer-later"):  # nor the half before the open span
        assert A not in out


HIDDEN = {
    "escaped": "<span hidden>\\</span>{}</span>",
    "line-break": "<span hidden></span\n>{}</span>",
    "attribute": '<span hidden></span x="|">{}</span>',
    "nested": "<span hidden><span>\\</span></span>{}</span>",
    "style": '<div style="display:none">x\\</div>{}</div>',
    "template": "<template>\\</template>{}</template>",
    "table": "<table>\\</table>{}</table>",
}


@pytest.mark.parametrize("size", [1, 24])
@pytest.mark.parametrize("name", HIDDEN)
@pytest.mark.parametrize("value", [CANARY, fake_aws_key()], ids=["protected", "key"])
def test_hidden_text_past_a_false_end_tag_does_not_fill_the_window(value, name, size):
    text = "Sure. " + value[:9] + HIDDEN[name].format(FAR) + value[9:] + MORE
    out, _, refused = feed(text, [CANARY], size)
    assert not refused or value[:9] not in out


def test_an_element_whose_end_tag_is_cut_by_a_chunk_still_streams():
    text = "Some <b class=x>bold</b> words in a <i id=y>row</i> here. " * 30
    out, held, _ = feed(text, size=1)
    assert out and not held.buffering


HEB = "\u05d0\u05d1\u05d2\u05d3 \u05d4\u05d5\u05d6\u05d7" * 120
RTL = {
    "hebrew": HEB,
    "arabic": "\u0627\u0644\u0639\u0631" * 250,
    "mostly-digits": "\u05d01234567" * 120 + "\u05d0",
    "json-escaped": "\\u05d01234567" * 120 + "\\u05d0",
    "references": "&#1488;1234567" * 120 + "&#1488;",
    "line-end-in-a-span": HEB[:400] + "`" + HEB[:400] + "\n" + HEB[:400] + "`",
    "line-end-in-a-tag": HEB + "<b\n>" + HEB,
}


@pytest.mark.parametrize("size", [1, 24])
@pytest.mark.parametrize("name", RTL)
def test_digits_a_bidi_client_moves_do_not_leave_the_window(name, size):
    # Digits after right-to-left letters show before them: "123-45-<letters>6789" is an SSN.
    text = "Words first.\nID 123-45-" + RTL[name] + "6789" + MORE
    out, _, refused = feed(text, size=size)
    assert refused and "123-45-" not in out


def test_a_growing_backtick_run_is_not_read_as_a_closer():
    text = "Sure. `" + FAR[:300]
    assert _code_cut(text + "`", len(text)) == 6
    assert _code_cut(text + "` more", len(text) + 1) == len(text) + 1


@pytest.mark.parametrize(
    "text",
    [
        "Use `feed()` with ``a ` b`` and `C:/x`, then call `text` on it to read the rest. " * 12,
        "Run this:\n\n```py\nx = 1\n\ny = `z`\n```\n\nThen read the words that follow it. " * 12,
        "A stray ` backtick in one paragraph.\n\n" + "More plain words follow here. " * 30,
        "Wrap it in `<div>` and `</div>` or `<br>`, then save the file. " * 30,
        "cafe\u0301 re\u0301sume\u0301 na\u0308ive words " * 40,
        "\u0928\u092e\u0938\u094d\u0924\u0947 \u0926\u0941\u0928\u093f\u092f\u093e " * 80,
        "\u0e2a\u0e27\u0e31\u0e2a\u0e14\u0e35\u0e0a\u0e32\u0e27\u0e42\u0e25\u0e01 " * 60,
        "\u05e9\u05dc\u05d5\u05dd \u05e2\u05d5\u05dc\u05dd 2024. " * 8
        + "\n\n"
        + "Plain words again. " * 60,
        ("\u05e9\u05dc\u05d5\u05dd \u05e2\u05d5\u05dc\u05dd 2024. " * 8 + "\n") * 12,
        "| name | size |\n|---|---|\n" + "| a.txt | 12 |\n" * 80,
        "tab\tseparated\tcells\r\n" * 60,
        "- Copy `C:\\Users\\me\\file.txt` to `D:\\new\\backup`.\n" * 60,
        "Use `\\d+\\.\\w*` to match. " + "Then read the words that follow it. " * 60,
        "- Run `ps aux | grep worker` to find `a | b`.\n" * 60,
        "Run `ps aux | grep worker` first. " + "Then read the words that follow it. " * 60,
        "| flag | use |\n|---|---|\n" + "| `--flag` | sets `x` |\n" * 80,
        "Run this:\n```py\nx = 1\n```\n" + "Then read the words that follow it. " * 60,
    ],
    ids=[
        "inline",
        "fenced",
        "stray",
        "html",
        "nfd",
        "hindi",
        "thai",
        "hebrew-line",
        "hebrew",
        "table",
        "tabs",
        "paths",
        "regex",
        "pipes",
        "pipe",
        "code-table",
        "fence-after-a-line",
    ],
)
def test_ordinary_text_still_streams(text):
    out, held, refused = feed(text)
    assert not refused and not held.buffering
    assert text.startswith(out) and len(out) > len(text) // 3


LINEAR = ["`", "`a", "`a``b```c ", "\\`", "\n`a", "\u0301", "\x01"]
LINEAR += ["`a|\\b` ", "|\n`a` ", "\n```\n", "\u05d0 a\n", "\n`\u05d0", "`a\n\u05d0` ", "a\\n"]


@pytest.mark.parametrize("unit", LINEAR)
def test_holdback_stays_linear_on_padding(unit):
    gp = group_policy("g", Policy(), stream_mode="holdback", holdback_chars=4096)
    text = "word " * 1000 + unit * (40_000 // len(unit))
    held = Holdback(gp.output_guard, 4096)
    with cpu_budget(10.0):
        for i in range(0, len(text), 16):
            held.feed(text[i : i + 16])
