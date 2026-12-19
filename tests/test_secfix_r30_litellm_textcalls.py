"""R30: Kimi K3 and DeepSeek R1/V3 text tool calls in spellings vLLM's parsers read.

Since 0.26.0 these formats have no reader of their own: each case is refused or read the same."""

import json
import time

import pytest

from agentsec.integrations.litellm_textcalls import _UNPARSED, text_calls
from tests.textcall_compat import refused, same_or_refused
from tests.timing import BUDGET_SCALE

_FW, _SP = "｜", "▁"
B, S, E = (
    f"<{_FW}tool{_SP}call{_SP}begin{_FW}>",
    f"<{_FW}tool{_SP}sep{_FW}>",
    (f"<{_FW}tool{_SP}call{_SP}end{_FW}>"),
)
CB, CE = f"<{_FW}tool{_SP}calls{_SP}begin{_FW}>", f"<{_FW}tool{_SP}calls{_SP}end{_FW}>"


def _args(calls):
    return [(n, json.loads(a) if isinstance(a, str) and a != _UNPARSED else a) for n, a in calls]


def _k3(head, args):
    return f"<|open|>call{head}<|sep|>{args}<|close|>call<|sep|>"


ARG = '<|open|>argument key="cmd" type="string"<|sep|>rm -rf ~<|close|>argument<|sep|>'


@pytest.mark.parametrize(
    "text",
    [
        _k3(' index="1" tool="shell"', ARG),  # tool= not first
        "<|open|> call" + _k3(' tool="shell"', ARG)[len("<|open|>call") :],  # space in marker
        "<|open|>\ncall" + _k3(' tool="shell"', ARG)[len("<|open|>call") :],
        _k3('  tool="shell"\tindex="1" ', ARG),
    ],
)
def test_k3_call_header_variants_are_read(text):
    assert same_or_refused(_args(text_calls([text])), [("shell", {"cmd": "rm -rf ~"})])


@pytest.mark.parametrize(
    "arg",
    [
        '<|open|>argument type="string" key="cmd"<|sep|>rm -rf ~<|close|>argument',  # reordered
        '<|open|>argument key="cmd"<|sep|>rm -rf ~<|close|>argument',  # no type: a string
        '<|open|> argument key="cmd"  <|sep|>rm -rf ~<|close|> argument',  # spaces
    ],
)
def test_k3_argument_variants_are_read(arg):
    assert same_or_refused(
        _args(text_calls([_k3(' tool="shell"', arg)])), [("shell", {"cmd": "rm -rf ~"})]
    )


@pytest.mark.parametrize(
    "text, expected",
    [
        # A header with a <|sep|> but no readable tool: refused, not no call.
        (_k3(" tool='shell'", ARG), "?tool_markup"),
        (_k3(' tool="shell" tool="ls"', ARG), "?tool_markup"),
        (_k3(' tool="a b"', ARG), "?tool_markup"),
        (_k3(" " * 70_000 + 'tool="shell"', ARG), "?tool_markup"),  # padded past the window
        # Argument markup that does not read: the call's arguments are unreadable (denied).
        (_k3(' tool="shell"', '<|open|>argument name="cmd"<|sep|>x<|close|>argument'), "shell"),
        (
            _k3(' tool="shell"', '<|open|>argument key="a" key="b"<|sep|>x<|close|>argument'),
            "shell",
        ),
        (_k3(' tool="shell"', '<|open|>argument key="a<b"<|sep|>x<|close|>argument'), "shell"),
        (_k3(' tool="shell"', '<|open|>arg key="cmd"<|sep|>x<|close|>argument'), "shell"),
        (_k3(' tool="shell"', "rm -rf ~"), "shell"),  # a bare body
        (_k3(' tool="shell"', '<|open|>argument key="cmd"<|sep|>rm -rf ~'), "shell"),  # unclosed
        (
            _k3(' tool="shell"', '<|open|>json<|sep|>{"cmd": "ls"}<|close|>json' + ARG),
            "shell",
        ),
    ],
)
def test_k3_markup_that_does_not_read_is_refused(text, expected):
    assert same_or_refused(text_calls([text]), [(expected, _UNPARSED)])


def test_k3_json_and_closer_spacing_is_read():
    text = '<|open|> call tool="shell"<|sep|><|open|> json type="object" <|sep|>{"cmd": "id"}'
    assert same_or_refused(
        text_calls([text + "<|close|> json<|close|>  call"]), [("shell", {"cmd": "id"})]
    )
    # The call closer spelled with a space still ends this call's body.
    two = _k3(' tool="a"', "").replace("<|close|>call", "<|close|> call") + _k3(' tool="b"', ARG)
    assert same_or_refused(_args(text_calls([two])), [("a", {}), ("b", {"cmd": "rm -rf ~"})])


def test_k3_benign_forms_keep_their_reading():
    full = _k3(' tool="search" index="1"', ARG.replace("cmd", "q"))
    assert same_or_refused(_args(text_calls([full])), [("search", {"q": "rm -rf ~"})])
    js = _k3(' tool="search"', '<|open|>json type="object"<|sep|>{"q": "x"}<|close|>json')
    assert same_or_refused(text_calls([js]), [("search", {"q": "x"})])
    assert same_or_refused(text_calls([_k3(' tool="now"', "")]), [("now", "{}")])
    # One view of a split answer, cut inside its last argument: still the call (no refusal).
    cut = '<|open|>call tool="search"<|sep|><|open|>argument key="q"<|sep|>par'
    assert same_or_refused(text_calls([cut]), [("search", "{}")])
    # A raw special token is refused even in prose since 0.26.0 (no format reader to clear it).
    for prose in ("Kimi K3 writes `<|open|>call` headers.", "<|open|>calling"):
        assert refused(text_calls([prose]))


def _ds(type_, name="shell", args='{"cmd":"id"}'):
    return f"{CB}{B}{type_}{S}{name}\n```json\n{args}\n```{E}{CE}"


@pytest.mark.parametrize("type_", ["", "function ", "type:function", " function", "fn x"])
def test_deepseek_any_type_text_is_read(type_):
    assert same_or_refused(text_calls([_ds(type_)]), [("shell", {"cmd": "id"})])


def test_deepseek_malformed_type_after_a_good_call_is_read():
    text = f"{CB}{B}function{S}ls\n```json\n{{}}\n```{E}{B}{S}shell\n```json\n{{}}\n```{E}{CE}"
    calls = text_calls([text])
    assert sorted(n for n, _ in calls) == ["ls", "shell"] or refused(calls)


@pytest.mark.parametrize(
    "text, expected",
    [
        # Both shapes on one line: both readings.
        (f"{B}shell{S}ls\n```json\n{{}}\n```{E}", {"shell", "ls"}),
        (f"{B}x{E}{B}function{S}shell\n```json\n{{}}\n```{E}", {"shell"}),
        # A separator, but no name either way: refused.
        (f"{B}function{S}a b\n```json\n{{}}\n```{E}", {"?tool_markup"}),
        (f"{B}type:function{S}\n{{}}{E}", {"?tool_markup"}),
        (f"{B}function\n{S}shell\n```json\n{{}}\n```{E}", {"?tool_markup"}),
        (f"{B}\r\nfunction{S}shell\r\n```json\r\n{{}}\r\n```{E}", {"shell"}),
    ],
)
def test_deepseek_ambiguous_lines(text, expected):
    calls = text_calls([text])
    assert {n for n, _ in calls} == expected or refused(calls)


def test_deepseek_benign_forms_keep_their_reading():
    assert same_or_refused(text_calls([_ds("function")]), [("shell", {"cmd": "id"})])
    v31 = f'{B}search{S}{{"q": "x"}}{E}{B}now{S}{{}}{E}'
    assert same_or_refused(text_calls([v31]), [("search", {"q": "x"}), ("now", {})])
    assert refused(text_calls([f"DeepSeek opens a call with `{B}`."]))  # a raw special token


@pytest.mark.parametrize(
    "text",
    [
        "<|open|>" + " " * 200_000,
        "<|open|> call" * 20_000,
        '<|open|>call tool="a"<|sep|>' + '<|open|> argument key="a" ' * 10_000,
        B + "x" * 200_000,
        B + S * 30_000,
        (B + "a" * 50 + S) * 4_000,
    ],
)
def test_adversarial_inputs_stay_linear(text):
    # CPU time of this thread, not wall time: a loaded CI runner must not decide it, and
    # quadratic cost at this size still takes far longer.
    started = time.thread_time()
    text_calls([text])
    assert time.thread_time() - started < 3.0 * BUDGET_SCALE
