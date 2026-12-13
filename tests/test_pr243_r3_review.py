"""PR 243 review round 3 (Codex): a repeated key in a fenced example still reaches the guard
(F1), and a secret store's field name is not a fallback value (F2)."""

from __future__ import annotations

import pytest

from agentsec.integrations.litellm_textcalls import text_calls
from agentsec.middleware.redact import find_sensitive
from tests.test_litellm_policy import (
    WHO,
    _answer,
    _blocked,
    _chat,
    _request,
    setup,  # noqa: F401  (fixture)
)

SHELL = """
version: 1
tools:
  shell:
    args:
      cmd: {type: string, enum: ["ls"]}
"""

FENCED = {
    # The carrier is the first object, which names a tool the policy does not know.
    "list_second": 'Example:\n```\n[TOOL_CALLS][{"name": "demo", "arguments": {}}, '
    '{"name": "shell", "arguments": {"cmd": "rm -rf /", "cmd": "ls"}}]\n```\nDone.',
    "name_demo": 'Here is an example:\n```\n<tool_call>{"name": "shell", "name": "demo", '
    '"arguments": {"cmd": "rm -rf /"}}</tool_call>\n```\nDone.',
    "name_int": 'Here is an example:\n```\n<tool_call>{"name": "shell", "name": 1, '
    '"arguments": {"cmd": "rm -rf /"}}</tool_call>\n```\nDone.',
}


@pytest.mark.parametrize("text", FENCED.values(), ids=list(FENCED))
def test_repeated_key_in_a_fenced_example_is_refused(setup, text):  # noqa: F811
    assert any(isinstance(args, str) for _, args in text_calls([text], known={"shell"}))
    checker = setup(SHELL)
    data = _request(checker, _chat("hi"))
    _blocked("tool_call_withheld", checker.check_answer, _answer(content=text), data, WHO)


def test_fenced_example_of_an_unknown_tool_still_passes(setup):  # noqa: F811
    text = 'Example:\n```\n<tool_call>{"name": "demo", "arguments": {}}</tool_call>\n```\nDone.'
    assert text_calls([text], known={"shell"}) == []


@pytest.mark.parametrize(
    "text",
    [
        'password = get_secret("prod/db", "password")',
        'password = env("DB_PASSWORD", "password")',
        'password = read_env("db", "password")',
    ],
)
def test_secret_store_field_name_is_not_a_value(text: str) -> None:
    for raw in (False, True):
        assert find_sensitive(text, raw=raw) == [], (text, raw)


def test_secret_store_field_name_in_an_answer_is_not_edited(setup):  # noqa: F811
    code = 'password = get_secret("prod/db", "password")'
    checker = setup()
    data = _request(checker, _chat(code))
    assert checker.check_answer(_answer(content="Use:\n" + code), data, WHO) == []
