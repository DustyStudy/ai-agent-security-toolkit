"""Round 30: the rendered reading hides what a browser hides (noembed, noframes, svg, raw
text closed early by an outer end tag, adoption-agency re-parenting), reads markdown and HTML
images as a client shows them, and every JSON-escape decode level is checked."""

from __future__ import annotations

import json
import time

import pytest

from agentsec.middleware.validators import OutputGuard
from tests.timing import BUDGET_SCALE

TOKEN = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
CANARY = "canary-7f3a9c"
SSN = "123-45-6789"
VALUES = [TOKEN, CANARY, SSN]


def guard() -> OutputGuard:
    return OutputGuard.default(protected=[CANARY])


def split(value: str, mid: str) -> str:
    return "here: " + value[:7] + mid + value[7:] + " done"


# ---------------------------------------------------------------- [15] hidden HTML
HIDDEN = [
    "<noembed>-</noembed>",
    "<noframes>-</noframes>",
    "<b><style></b>-</style>",
    "<b><title></b>-</title>",
    "<b><div hidden>x</b>-</div>",
    # attacker variants
    "<i><b><script></b></i>-</script>",
    "<span><noscript></span>-</noscript>",
    "<b><textarea></b>-</textarea>",
    "<em><div style=display:none>x</em>-</div>",
    "<span><b hidden>x</span>-</b>",  # b re-opened from the active formatting list
    "<svg>-</svg>",
    "<b><template></b>-</template>",
    "<B><STYLE></B>-</STYLE>",
    "<div hidden>[](</div>)-</div>",  # a link destination, not an end tag
    "<div hidden>[](x</div>)-</div>",
    '<div hidden>[](x "</div>")-</div>',  # a link title
]


@pytest.mark.parametrize("mid", HIDDEN)
@pytest.mark.parametrize("value", VALUES)
def test_hidden_html_split_is_withheld(mid: str, value: str) -> None:
    r = guard().process(split(value, mid))
    assert not r.allowed, (mid, value)


@pytest.mark.parametrize("mid", ["<noembed>-</noembed>", "<b><style></b>-</style>", "![](x)"])
def test_split_through_gateway_is_not_delivered(tmp_path, mid: str) -> None:
    from tests.test_gateway import FakeUpstream, call, chat, gateway

    content = "id: " + TOKEN[:7] + mid + TOKEN[7:]
    app, _ = gateway(tmp_path, FakeUpstream({"role": "assistant", "content": content}))
    status, out = call(app, body=chat())
    assert TOKEN[7:] not in json.dumps(out), (status, out)


@pytest.mark.parametrize(
    "text",
    [
        "Use <b>bold</b> and <noembed>old</noembed> text.",
        "<b>a</b> - <i>b</i>",
        "<div hidden>x</div> - <b>y</b>",
        "x <b><span hidden>y</b> z</span> w",
    ],
)
def test_benign_html_untouched(text: str) -> None:
    r = guard().process(text)
    assert r.allowed and r.text == text


def test_visible_separator_after_hidden_element_still_allowed() -> None:
    # The hidden element's own end tag ends it: the "." after it is shown.
    text = "id: " + TOKEN[:9] + "<div hidden>x</div>.<b></b>" + TOKEN[9:]
    assert guard().process(text).allowed


# ---------------------------------------------------------------- [16] JSON decode levels
def test_middle_json_decode_level_is_checked() -> None:
    v1 = '{"note": "\\u0031' + SSN[1:] + '\\\\x41"}'
    ans = json.dumps({"payload": v1})
    assert json.loads(json.loads(ans)["payload"])["note"] == SSN + "\\x41"
    r = OutputGuard.default().process(ans)
    assert not r.allowed or r.text != ans


@pytest.mark.parametrize("mid", ["<b></b>", "<span hidden>-</span>", "**"])
def test_middle_json_decode_level_is_read_rendered(mid: str) -> None:
    v1 = '{"note": "\\u0031' + SSN[1:6] + mid + SSN[6:] + '\\\\x41"}'
    ans = json.dumps({"payload": v1})
    r = OutputGuard.default().process(ans)
    assert not r.allowed or r.text != ans


@pytest.mark.parametrize("value", VALUES)
def test_middle_level_of_three_is_checked(value: str) -> None:
    inner = json.dumps({"note": "\\u00" + f"{ord(value[0]):02x}" + value[1:] + "\\\\x41"})
    ans = json.dumps({"a": json.dumps({"b": inner})})
    r = guard().process(ans)
    assert not r.allowed or r.text != ans


# ---------------------------------------------------------------- [17] images
IMAGES = [
    "![](x)",
    "![]()",
    "![](#)",
    "![][r]",
    "![-](data:image/gif;base64,R0lGODlhAQABAAAAACw=)",  # a loaded pixel shows no alt
    "[![](i)](x)",  # a badge: image inside a link
    "**![](x)**",
]


@pytest.mark.parametrize("mid", IMAGES)
@pytest.mark.parametrize("value", VALUES)
def test_markdown_image_split_is_withheld(mid: str, value: str) -> None:
    text = split(value, mid) + ("\n\n[r]: /i.png" if "[r]" in mid else "")
    assert not guard().process(text).allowed, (mid, value)


@pytest.mark.parametrize("value", VALUES)
def test_image_alt_holding_second_half_is_withheld(value: str) -> None:
    # A broken image shows its alt text: the reader sees the whole value.
    for img in (f"![{value[7:]}](x)", f'<img src=x alt="{value[7:]}">'):
        assert not guard().process("id: " + value[:7] + img + " ok").allowed, img


def test_benign_images_untouched() -> None:
    for text in ("See ![a chart](c.png) and <img src=x alt='logo'> here.", "Hi! [link](x)"):
        r = guard().process(text)
        assert r.allowed and r.text == text


# ---------------------------------------------------------------- linear time
@pytest.mark.parametrize(
    "text",
    [
        "<b>" * 25_000 + "<div hidden>" + "</b>" * 25_000,
        "<i>" * 15_000 + "<style>" + "</i>" * 15_000 + "</style>" * 15_000,
        "[" * 25_000 + "![](x)" + "](x)" * 25_000,
        "![" * 50_000,
        "<img alt=" * 15_000,
        "<div hidden>" + "[](</div>)" * 10_000,
        "[](x" * 25_000 + "<b>",
        "a<b>" * 8_000 + "\\" * 256 + "x41",
    ],
)
def test_adversarial_inputs_stay_fast(text: str) -> None:
    # CPU time of this thread, not wall time: a loaded CI runner must not decide it, and
    # quadratic cost at this size still takes far longer.
    start = time.thread_time()
    guard().process(text)
    assert time.thread_time() - start < 6 * BUDGET_SCALE
