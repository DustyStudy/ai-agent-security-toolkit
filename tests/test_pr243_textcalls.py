"""PR 243 review: written tool calls keep every occurrence (H1) and refuse a repeated JSON key
(H2), as the structured path does."""

from __future__ import annotations

import json
from typing import Any

import pytest

from agentsec.integrations.litellm_textcalls import text_calls
from agentsec.middleware.validators import _unique_keys
from tests.test_litellm_policy import (
    WHO,
    _answer,
    _blocked,
    _chat,
    _chunk,
    _records,
    _request,
    _stream,
    setup,  # noqa: F401  (fixture)
)

ONCE = """
version: 1
tools:
  shell:
    max_calls: 1
    args:
      cmd: {type: string, enum: ["ls"]}
"""
CALL = '<tool_call>{"name": "shell", "arguments": {"cmd": "ls"}}</tool_call>'


# ------------------------------------------------------------------ H1: every occurrence
def test_identical_calls_in_one_text_are_each_returned():
    assert text_calls([CALL + "\n" + CALL]) == [("shell", {"cmd": "ls"})] * 2


def test_overlapping_views_of_one_call_count_once():
    # The same occurrence read in a part, in the joined parts and in a stream view.
    assert text_calls([CALL, "Sure. " + CALL, CALL]) == [("shell", {"cmd": "ls"})]
    # Two parts with one call each, and the joined text holding both: two calls, not three.
    assert text_calls([CALL, CALL + " ", CALL + CALL]) == [("shell", {"cmd": "ls"})] * 2


def test_one_call_passes_max_calls_one(setup):  # noqa: F811
    checker = setup(ONCE)
    data = _request(checker, _chat("hi"))
    assert checker.check_answer(_answer(content=CALL), data, WHO) == []


def test_two_identical_written_calls_hit_max_calls(setup, tmp_path):  # noqa: F811
    checker = setup(ONCE)
    data = _request(checker, _chat("hi"))
    _blocked("tool_call_withheld", checker.check_answer, _answer(content=CALL + CALL), data, WHO)


def test_two_identical_streamed_written_calls_hit_max_calls(setup):  # noqa: F811
    checker = setup(ONCE)
    _blocked("tool_call_withheld", _stream, checker, [_chunk(CALL), _chunk("\n" + CALL)])


def test_one_streamed_written_call_passes(setup):  # noqa: F811
    _stream(setup(ONCE), [_chunk(CALL[:20]), _chunk(CALL[20:])])


# ------------------------------------------------------------------ H2: repeated JSON key
DUP = '{"cmd": "rm -rf /tmp/x", "cmd": "ls"}'
DUP_FORMS = {
    "hermes": f'<tool_call>{{"name": "shell", "arguments": {DUP}}}</tool_call>',
    "hermes_nested": '<tool_call>{"name": "shell", "arguments": '
    '{"cmd": "ls", "o": {"a": 1, "a": 2}}}</tool_call>',
    "hermes_outer": '<tool_call>{"name": "search", "name": "shell", '
    '"arguments": {"cmd": "ls"}}</tool_call>',
    "llama31": f"<function=shell>{DUP}</function>",
    "mistral": f"[TOOL_CALLS]shell[ARGS]{DUP}",
    "mistral_list": f'[TOOL_CALLS][{{"name": "shell", "arguments": {DUP}}}]',
    "llama3_bare": f'{{"name": "shell", "parameters": {DUP}}}',
    "python_tag": f'<|python_tag|>{{"name": "shell", "parameters": {DUP}}}',
    "dsml_nested": '<｜DSML｜invoke name="shell">\n<｜DSML｜parameter name="cmd" string="true">ls'
    '</｜DSML｜parameter>\n<｜DSML｜parameter name="o" string="false">{"a": 1, "a": 2}'
    "</｜DSML｜parameter>\n</｜DSML｜invoke>",
}


@pytest.mark.parametrize("text", DUP_FORMS.values(), ids=list(DUP_FORMS))
def test_repeated_json_key_is_refused(setup, tmp_path, text):  # noqa: F811
    (call,) = text_calls([text])
    with pytest.raises(ValueError):  # JSON text that still holds the repeated key
        json.loads(call[1], object_pairs_hook=_unique_keys)
    checker = setup(ONCE)
    data = _request(checker, _chat("hi"))
    _blocked("tool_call_withheld", checker.check_answer, _answer(content=text), data, WHO)
    (malformed,) = [
        r
        for r in _records(tmp_path, "litellm_tool_call_malformed")
        if r["data"]["tool"] in ("shell", "?tool_markup")
    ]
    # A list form's text is the whole list: refused as not an object before the key check.
    # A format with no reader since 0.26.0 (Llama 3.1 <function=>{json}, Mistral [ARGS], DSML)
    # is refused as unreadable.
    assert malformed["data"]["reason"] in (
        "Tool call refused: duplicate key in arguments",
        "Tool call refused: arguments must be a JSON object",
        "Tool call refused: arguments were not valid JSON",
    )


def test_repeated_key_in_a_json_answer_that_is_no_call_passes(setup):  # noqa: F811
    text = '{"a": 1, "a": 2}'
    assert text_calls([text]) == []
    checker = setup(ONCE)
    data = _request(checker, _chat("hi"))
    view: Any = _answer(content=text)
    assert checker.check_answer(view, data, WHO) == []


def test_unique_keys_still_parse_to_a_dict():
    text = '<tool_call>{"name": "shell", "arguments": {"cmd": "ls", "o": {"a": 1}}}</tool_call>'
    assert text_calls([text]) == [("shell", {"cmd": "ls", "o": {"a": 1}})]
