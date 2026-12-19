"""Round 29: tool calls written as text. A call with both "arguments" and "parameters" was judged
by "arguments" alone, and a whole-answer one with a non-object "arguments" was read as data,
though Meta's llama-models runs "parameters" (#1); a JSON5 comment next to the name key hid a
Hermes or Mistral call from the lenient name read (#3); a GLM call with stray text before its
arguments, or a Qwen3-Coder function whose body holds no parameter, was dropped though vLLM's
parsers run it (#4)."""

from __future__ import annotations

import pytest

from agentsec.integrations.litellm_textcalls import text_calls
from tests.test_litellm_policy import (
    WHO,
    _answer,
    _answered,
    _blocked,
    _chat,
    _request,
    setup,  # noqa: F401  (fixture)
)
from tests.textcall_compat import refused
from tests.timing import cpu_budget

DENY = (
    "version: 1\ntools:\n  search:\n    args:\n      q: {type: string}\n"
    "  shell: {allow: false}\n  wipe_db: {allow: false}\n"
)
ENUM = (
    "version: 1\ntools:\n  search: {}\n  shell:\n    args:\n"
    '      cmd: {type: string, enum: ["ls", "date"]}\n'
)


def _withheld(checker, text: str) -> None:
    data = _request(checker, _chat("hi"))
    _blocked("tool_call_withheld", checker.check_answer, _answer(content=text), data, WHO)


def _delivered(checker, text: str) -> None:
    view = _answer(content=text)
    _answered(checker, view)
    assert view["choices"][0]["message"]["content"] == text


# ------------------------------------------------------- #1: "arguments" and "parameters"
BOTH = {
    "bare_null_arguments": (
        DENY,
        '{"type":"function","name":"shell","arguments":null,"parameters":{"cmd":"id"}}',
    ),
    "bare_list_arguments": (DENY, '{"name":"shell","arguments":[],"parameters":{"cmd":"id"}}'),
    "bare_string_arguments": (DENY, '{"name":"shell","arguments":"","parameters":{"cmd":"id"}}'),
    "bare_allowed_arguments": (
        ENUM,
        '{"type":"function","name":"shell","arguments":{"cmd":"ls"},"parameters":{"cmd":"whoami"}}',
    ),
    "bare_joined": (
        ENUM,
        '{"name":"search","parameters":{}}; {"name":"shell",'
        '"arguments":{"cmd":"ls"},"parameters":{"cmd":"whoami"}}',
    ),
    "python_tag_null": (
        ENUM,
        '<|python_tag|>{"name":"shell","arguments":null,"parameters":{"cmd":"whoami"}}',
    ),
    "hermes": (
        ENUM,
        '<tool_call>{"name":"shell","arguments":{"cmd":"ls"},'
        '"parameters":{"cmd":"whoami"}}</tool_call>',
    ),
    "mistral_list": (
        ENUM,
        '[TOOL_CALLS][{"name":"shell","arguments":{"cmd":"ls"},"parameters":{"cmd":"whoami"}}]',
    ),
}


@pytest.mark.parametrize(("policy", "text"), BOTH.values(), ids=list(BOTH))
def test_a_call_with_both_argument_keys_is_judged_on_both(setup, policy, text):  # noqa: F811
    assert any(name == "shell" for name, _ in text_calls([text]))
    _withheld(setup(policy), text)


def test_argument_keys_are_compared_as_json():
    # Equal in Python (1 == true == 1.0) but not to a client.
    for other in ("true", "1.0"):
        text = '<tool_call>{"name":"a","arguments":{"n":1},"parameters":{"n":%s}}</tool_call>'
        assert text_calls([text % other]) == [("a", "<unparsed>")]


def test_matching_argument_keys_stay_a_normal_call(setup):  # noqa: F811
    text = '{"name":"shell","arguments":{"cmd":"ls"},"parameters":{"cmd":"ls"}}'
    assert text_calls([text]) == [("shell", {"cmd": "ls"})]
    _delivered(setup(ENUM), text)
    # Neither key an object: still a call (vLLM's xlam runs any arguments); differing: refused.
    text = '{"name":"shell","arguments":["-x"],"parameters":"y"}'
    assert text_calls([text]) == [("shell", "<unparsed>")]


# ----------------------------------------------------- #3: JSON5 comments by the name key
COMMENTED = {
    "before_colon": "<tool_call>{name/**/: 'shell', arguments: {cmd: 'id'}}</tool_call>",
    "after_colon": "<tool_call>{name: /**/'shell', arguments: {cmd: 'id'}}</tool_call>",
    "line_comment": "<tool_call>{name: // pick\n'shell', arguments: {cmd: 'id'}}</tool_call>",
    "mistral": "[TOOL_CALLS][{name: /**/'shell', arguments: {}}]",
    "python_tag": "<|python_tag|>{name /* x */ : 'shell', arguments: {}}",
    "leading_comment": "<tool_call>/* c */{name/**/: 'shell', arguments: {}}</tool_call>",
    # A comment marker in a string is text, not a comment: the name after it is still read.
    "marker_in_string": "<tool_call>{x: '/*', name: 'shell', y: '*/'}</tool_call>",
    "quoted_key": '<tool_call>{"name"/**/:"shell", arguments: {}}</tool_call>',
    "bom_whitespace": "<tool_call>{name\ufeff: 'shell'}</tool_call>",
    # A line comment ends at any JSON5 line terminator, not only a newline.
    "line_separator": "<tool_call>{x: 1 // c\u2028 name: 'shell'}</tool_call>",
    "carriage_return": "<tool_call>{x: 1 // c\r name: 'shell'}</tool_call>",
}


@pytest.mark.parametrize("text", COMMENTED.values(), ids=list(COMMENTED))
def test_a_json5_comment_does_not_hide_the_name(setup, text):  # noqa: F811
    calls = text_calls([text])
    assert ("shell", "<unparsed>") in calls or refused(calls)
    _withheld(setup(DENY), text)


def test_a_commented_out_name_does_not_stand_for_the_real_one(setup):  # noqa: F811
    # In a code block of a longer answer only known names count: the name in the comment
    # ('zzz') is not the one json5 reads.
    text = "Run this:\n```\n<tool_call>{/* name: 'zzz' */ name: 'shell'}</tool_call>\n```\n"
    assert ("shell", "<unparsed>") in text_calls([text], known={"shell"})
    _withheld(setup(DENY), text)


# ------------------------------------------- #4: GLM and Qwen3-Coder bodies with stray text
STRAY = {
    "glm_stray_line": (
        ENUM,
        "<tool_call>shell\nrunning:\n<arg_key>cmd</arg_key>\n"
        "<arg_value>whoami</arg_value>\n</tool_call>",
    ),
    "glm_stray_denied": (DENY, "<tool_call>shell\nok\n</tool_call>"),
    "glm_stray_and_name_key": (DENY, "<tool_call>search\ncall: {name: 'shell'}\n</tool_call>"),
    "qwen3_stray": (DENY, "<tool_call>\n<function=wipe_db>\nnow\n</function>\n</tool_call>"),
    "qwen3_bad_param": (
        DENY,
        "<tool_call>\n<function=wipe_db>\n<parameter >x</parameter>\n</function>\n</tool_call>",
    ),
    "qwen3_unclosed_in_tool_call": (DENY, "<tool_call>\n<function=wipe_db>\nnow"),
    "qwen3_closed_alone": (DENY, "<function=wipe_db>\nnow\n</function>"),
    "qwen3_far_in_tool_call": (
        DENY,
        "<tool_call>\nthinking" + " " * 300 + "\n<function=wipe_db>\nnow",
    ),
}


@pytest.mark.parametrize(("policy", "text"), STRAY.values(), ids=list(STRAY))
def test_a_body_with_stray_text_is_still_a_call(setup, policy, text):  # noqa: F811
    assert text_calls([text])
    _withheld(setup(policy), text)


def test_well_formed_and_prose_forms_are_unchanged(setup):  # noqa: F811
    # GLM has no reader since 0.26.0: refused whatever the tool.
    glm = "<tool_call>shell\n<arg_key>cmd</arg_key>\n<arg_value>ls</arg_value>\n</tool_call>"
    assert refused(text_calls([glm]))
    _withheld(setup(ENUM), glm)
    xml = "<tool_call>\n<function=search>\n<parameter=q>\nvpn\n</parameter>\n</function>\n</tool_call>"
    assert text_calls([xml]) == [("search", '{"q": "vpn"}')]
    _delivered(setup(DENY), xml)
    # Prose naming a format, with no closer and no wrapper, is not a call.
    assert text_calls(["Write <function=NAME> then the arguments."]) == []
    assert text_calls(["Wrap it in <tool_call>\nthe call\n"]) == []


# ---------------------------------------------------------------------------- timing
ADVERSARIAL = [
    "<tool_call>{" + "/*" * 100_000 + "</tool_call>",
    "<tool_call>{" + "'\\" * 100_000 + "</tool_call>",
    "<tool_call>{" + '"' * 200_000 + "</tool_call>",
    "<tool_call>{" + "//" * 100_000,
    "<tool_call>{" + "name/*" * 33_000 + "</tool_call>",
    "<tool_call>x\n" + "<tool_call>x\n" * 15_000,
    "<tool_call>\n<function=a>\n" + "<function=a>x" * 15_000,
]


@pytest.mark.parametrize("text", ADVERSARIAL)
def test_new_reads_stay_linear(text):
    with cpu_budget(1):
        text_calls([text])
