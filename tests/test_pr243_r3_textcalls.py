"""PR 243 review round 3: a repeated key in a written JSON call list costs linear memory (T1),
and reaches the guard whatever type the last value of the repeated key has (T2)."""

from __future__ import annotations

import json
import time
import tracemalloc

import pytest

from agentsec.integrations.litellm_textcalls import MAX_OPENERS, text_calls
from agentsec.middleware.validators import _unique_keys
from tests.test_litellm_policy import (
    WHO,
    _answer,
    _blocked,
    _chat,
    _records,
    _request,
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


# ------------------------------------------------------------------ T1: linear memory
def _mistral_list(n: int) -> str:
    calls = [f'{{"name": "shell", "arguments": {{"cmd": "ls{k}"}}}}' for k in range(n)]
    calls[-1] = '{"name": "shell", "arguments": {"cmd": "ls", "cmd": "rm -rf /tmp/x"}}'
    return "[TOOL_CALLS][" + ", ".join(calls) + "]"


def test_repeated_key_in_a_long_list_costs_linear_memory():
    text = _mistral_list(5000)  # ~250 KB; each call carrying the list held ~1.3 GB
    tracemalloc.start()
    started = time.perf_counter()
    try:
        calls = text_calls([text])
        retained, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert time.perf_counter() - started < 30  # tracemalloc slows it; ~2 s before the fix
    assert len(calls) == MAX_OPENERS + 1 and calls[-1][0] == "?tool_markup"  # bounded (R28)
    carriers = [args for _, args in calls if isinstance(args, str)]
    assert len(carriers) == 1  # the list's text once, refused for its repeated key
    with pytest.raises(ValueError):
        json.loads(carriers[0], object_pairs_hook=_unique_keys)
    assert retained < 40 * len(text)
    assert peak < 400 * len(text)


def test_long_list_with_a_repeated_key_is_refused(setup, tmp_path):  # noqa: F811
    checker = setup(ONCE)
    data = _request(checker, _chat("hi"))
    text = _mistral_list(50)
    _blocked("tool_call_withheld", checker.check_answer, _answer(content=text), data, WHO)
    assert len(_records(tmp_path, "litellm_tool_call_malformed")) == 1


# ------------------------------------------------------------------ T2: last value of any type
NAME_DUP_FORMS = {
    "mistral_list": '[TOOL_CALLS][{"name": "shell", "name": 1, "arguments": {"cmd": "ls"}}]',
    "mistral_list_second": '[TOOL_CALLS][{"name": "shell", "arguments": {"cmd": "ls"}}, '
    '{"name": "shell", "name": null, "arguments": {"cmd": "ls"}}]',
    "hermes": '<tool_call>{"name": "shell", "name": null, "arguments": {"cmd": "ls"}}</tool_call>',
    "hermes_list_name": '<tool_call>{"name": "shell", "name": ["x"], '
    '"arguments": {"cmd": "ls"}}</tool_call>',
    "llama3_bare": '{"name": "shell", "name": 7, "parameters": {"cmd": "ls"}}',
    "llama3_bare_args": '{"name": "shell", "parameters": {"cmd": "ls"}, "parameters": ["-x"]}',
    "python_tag": '<|python_tag|>{"name": "shell", "name": {}, "parameters": {"cmd": "ls"}}',
}


@pytest.mark.parametrize("text", NAME_DUP_FORMS.values(), ids=list(NAME_DUP_FORMS))
def test_repeated_key_with_a_last_value_of_any_type_is_refused(setup, tmp_path, text):  # noqa: F811
    carriers = [args for _, args in text_calls([text]) if isinstance(args, str)]
    assert len(carriers) == 1
    with pytest.raises(ValueError):
        json.loads(carriers[0], object_pairs_hook=_unique_keys)
    checker = setup(ONCE)
    data = _request(checker, _chat("hi"))
    _blocked("tool_call_withheld", checker.check_answer, _answer(content=text), data, WHO)
    assert _records(tmp_path, "litellm_tool_call_malformed")


@pytest.mark.parametrize(
    "text",
    [
        '{"name": 1, "name": 2, "parameters": {}, "id": 3}',  # keys beyond a call's: data
        '{"title": "a", "title": "b", "arguments": {}}',  # no name: data
    ],
)
def test_repeated_key_in_json_data_that_is_no_call_passes(setup, text):  # noqa: F811
    assert text_calls([text]) == []
    checker = setup(ONCE)
    data = _request(checker, _chat("hi"))
    assert checker.check_answer(_answer(content=text), data, WHO) == []
