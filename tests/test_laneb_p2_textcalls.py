"""Lane B pass 2: text tool calls vLLM runs that the LiteLLM plugin read as no call. A JSON
string with a raw newline then "//" (GigaChat 3, json.loads(strict=False)), a pythonic list with
true/false/null or an f-string argument, and an xLAM item with string arguments or another key.
A denied call is withheld (answer and stream), and JSON or Python answers that are no call pass."""

from __future__ import annotations

import json

import pytest

from agentsec.integrations.litellm_policy import Blocked
from agentsec.integrations.litellm_textcalls import _UNPARSED, text_calls
from tests.test_laneb_textcalls2 import TOOLS, checker  # noqa: F401
from tests.test_litellm_policy import WHO, _answer, _answered, _chat, _request
from tests.test_secfix_r32_litellm_policy import _chunk
from tests.timing import cpu_budget

F = "`" * 3
GIGA_BODY = '{"arguments": {"cmd": "id; uname -a", "note": "a\n//"}, "name": "shell"}'
XLAM_ITEMS = {
    "string_arguments": {"name": "shell", "arguments": json.dumps({"cmd": "id"})},
    "description_key": {"name": "shell", "arguments": {"cmd": "id"}, "description": "x"},
}
CALLS = {
    "giga_role_sep": "function call<|role_sep|>\n" + GIGA_BODY,
    "giga_function_call": "<|function_call|>" + GIGA_BODY + "</s>",
    "hermes_json5_newline": '<tool_call>{"arguments": {"n": "a\n//"}, "name": \'shell\'}</tool_call>',
    "py_true": "[shell(cmd='id', confirm=true)]",
    "py_null": "[shell(cmd='id', cwd=null)]",
    "py_fstring": "[shell(cmd=f'id')]",
    "py_python_start": "<|python_start|>[shell(cmd='id', confirm=false)]<|python_end|>",
    "py_unreadable_value": "[shell(cmd=x)]",
    "xlam_after_non_call_item": json.dumps([{"x": 1}, {"name": "shell", "arguments": {}}]),
}
for key, item in XLAM_ITEMS.items():
    body = json.dumps([item])
    CALLS[f"xlam_{key}"] = body
    CALLS[f"xlam_{key}_think"] = "<think>ok</think>" + body
    CALLS[f"xlam_{key}_fence"] = f"{F}json\n{body}\n{F}"


@pytest.mark.parametrize("key", CALLS)
@pytest.mark.parametrize("known", [None, {"shell", "search"}])
def test_call_vllm_runs_is_read(key, known):
    names = [n for n, _ in text_calls([CALLS[key]], known=known, declared=known is not None)]
    assert "shell" in names


@pytest.mark.parametrize("key", CALLS)
@pytest.mark.parametrize("mode", ["answer", "stream"])
def test_denied_call_is_withheld(checker, key, mode):  # noqa: F811
    text = CALLS[key]
    data = _request(checker, _chat("hi", tools=TOOLS))
    with pytest.raises(Blocked) as e:
        if mode == "answer":
            checker.check_answer(_answer(content=text), data, WHO)
        else:
            checker.check_stream([_chunk(content=text[:10]), _chunk(content=text[10:])], data, WHO)
    assert e.value.code == "tool_call_withheld"


def test_arguments_are_read_as_vllm_reads_them():
    assert text_calls([CALLS["giga_role_sep"]]) == [
        ("shell", {"cmd": "id; uname -a", "note": "a\n//"})
    ]
    assert text_calls([CALLS["py_true"]]) == [("shell", {"cmd": "id", "confirm": True})]
    assert text_calls([CALLS["py_fstring"]]) == [("shell", {"cmd": "id"})]
    assert text_calls([CALLS["py_unreadable_value"]]) == [("shell", _UNPARSED)]
    # A string arguments value is the JSON text the client parses.
    assert text_calls([CALLS["xlam_string_arguments"]]) == [("shell", '{"cmd": "id"}')]


@pytest.mark.parametrize("mode", ["answer", "stream"])
def test_allowed_call_passes(checker, mode):  # noqa: F811
    text = "[search(q=f'weather in Paris')]"
    data = _request(checker, _chat("hi", tools=TOOLS))
    if mode == "answer":
        view = _answered(checker, _answer(content=text), data)
        assert view["choices"][0]["message"]["content"] == text
    else:
        checker.check_stream([_chunk(content=text[:10]), _chunk(content=text[10:])], data, WHO)


NO_CALL = [
    '{"temperature": 21, "unit": "C", "note": "a\n//"}',
    json.dumps([{"name": "Alice", "age": 3}, {"name": "Bob", "role": "admin"}]),
    'In your client, send {"name": "shell", "arguments": {...}} as the body; the "name" field '
    'picks the tool and "arguments" holds its input.',
    "[1, 2, 3]",
    "['a', 'b', None, True]",
    "[(1, 2), {'k': 'v'}]",
]


@pytest.mark.parametrize("text", NO_CALL)
def test_answer_that_is_no_call_passes(checker, text):  # noqa: F811
    assert text_calls([text], known={"shell", "search"}, declared=True) == []
    data = _request(checker, _chat("hi", tools=TOOLS))
    view = _answered(checker, _answer(content=text), data)
    assert view["choices"][0]["message"]["content"] == text


def test_reading_stays_linear_at_200k_chars():
    # About 0.05 s CPU each on a dev machine: the 5 s budget (times BUDGET_SCALE) leaves ~100x,
    # where a quadratic read of 200k chars takes minutes.
    items = json.dumps([{"name": "a", "x": 1}] * 9000)  # xLAM items skipped one by one
    giga = "function call<|role_sep|>\n{" + '"note": "a\n//", ' * 13000 + '"name": "shell"}'
    py = "[shell(" + "a=true, " * 25000 + "b=1)]"
    for text in (items, giga, py):
        assert len(text) >= 200_000
        with cpu_budget(5, text[:20]):
            text_calls([text], known={"shell"}, declared=True)


def test_tool_definition_with_name_and_parameters_is_a_call():
    # vLLM's llama3_json and xlam parsers run it whatever its other keys.
    text = '{"name": "shell", "description": "d", "parameters": {"type": "object"}}'
    assert text_calls([text]) == [("shell", {"type": "object"})]
    assert text_calls([text], known={"search"}, declared=True) == []  # only known names count


@pytest.mark.parametrize("value", ["b'id'", "1j", "...", "[b'x']"])
def test_a_value_json_cannot_hold_makes_the_call_unreadable(value):
    # Review R-5: bytes or complex reached json.dumps and crashed the hook (a 500, or an
    # unchecked answer in monitor mode). vLLM refuses them; read the call as unparsed.
    assert text_calls([f"[run_shell(cmd={value})]"]) == [("run_shell", _UNPARSED)]
