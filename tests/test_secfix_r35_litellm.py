"""R35: Llama 4 tokens inside a string literal, and tool-call formats that were not read."""

import json

import pytest

from agentsec.integrations.litellm_textcalls import _UNPARSED, text_calls
from tests.textcall_compat import refused, same_or_refused
from tests.timing import cpu_budget

L, R, B = chr(91), chr(93), chr(124)
PS, PE = "<" + B + "python_start" + B + ">", "<" + B + "python_end" + B + ">"
EOT, EOM = "<" + B + "eot" + B + ">", "<" + B + "eom_id" + B + ">"
CMD = "rm -rf build"
SHELL = ("shell", {"command": CMD})
BROKEN = ("?tool_markup", _UNPARSED)
ARGS = json.dumps({"command": CMD})
OBJ = '{"name": "shell", "arguments": ' + ARGS + "}"
LIST = L + OBJ + R


def _read(calls):
    return [(n, json.loads(a) if isinstance(a, str) and a != _UNPARSED else a) for n, a in calls]


def _tag(name: str) -> str:
    return "<" + B + name + B + ">"


# LP-1: a token inside a string is text to vLLM's llama4_pythonic parser (it strips only a
# leading <|python_start|> and every <|python_end|>), so the call after it runs.
@pytest.mark.parametrize("tok", [EOT, EOM, PS])
def test_token_inside_string_does_not_hide_call(tok):
    text = L + 'ok(a="\\' + tok + '", b="), 1]#"), shell(command="' + CMD + '")' + R
    assert SHELL in text_calls([text])


def test_views_disagree_with_non_call_is_refused():
    # Raw it is [ok(...), shell(...)]; with <|python_end|> removed, [ok(...), 1]: fail closed.
    text = L + 'ok(a="\\' + PE + '", b="), 1]#"), shell(command="' + CMD + '")' + R
    calls = text_calls([text])
    assert BROKEN in calls


@pytest.mark.parametrize(
    "text",
    [
        PS + L + 'shell(command="' + CMD + '")' + R + PE,
        L + 'shell(command="' + CMD + '")' + R + PE,
        L + 'shell(command="' + CMD + '")' + R,
    ],
)
def test_llama4_wrapped_call_still_read_once(text):
    assert text_calls([text]) == [SHELL]


# LP-2 (a): xLAM.
@pytest.mark.parametrize(
    "text",
    [
        LIST,
        "\n" + LIST + "\n",
        "```json\n" + LIST + "\n```",
        "Sure, here:\n```json\n" + LIST + "\n```\nDone.",
        "<think>plan</think>\n" + LIST,
        "<think>plan</think>" + OBJ,
    ],
)
def test_xlam_forms_read(text):
    assert text_calls([text]) == [SHELL]


def test_xlam_fence_in_prose_counts_only_known_names():
    text = "An example:\n```json\n" + LIST + "\n```\nthat is all."
    assert text_calls([text], known=["search"]) == []
    assert text_calls([text], known=["shell"]) == [SHELL]


@pytest.mark.parametrize(
    "text",
    [
        "[1] See the docs.\n[2] And the notes.",
        L + "link" + R + "(https://example.com) is where it lives",
        "[1, 2, 3]",
        '[{"name": "Alice", "age": 3}]',
        'Data:\n```json\n{"name": "Alice", "items": [1, 2]}\n```',
        'Rows:\n```json\n[{"id": 1}, {"id": 2}]\n```',
        # A tool definition (name + parameters) is a call now, as vLLM's llama3_json reads it:
        # see tests/test_laneb_p2_textcalls.py.
        "<think>hmm</think>The answer is [1, 2].",
    ],
)
def test_ordinary_answers_pass(text):
    assert text_calls([text]) == []


# LP-2 (b): openers.
@pytest.mark.parametrize(
    "text",
    [
        "<tool_calls>" + LIST + "</tool_calls>",
        "<tool_calls>\n" + OBJ + "\n</tool_calls>",
        "<longcat_tool_call>" + OBJ + "</longcat_tool_call>",
        "<function_call> " + OBJ,
        _tag("tool_call") + LIST,
        _tag("action_start")
        + _tag("plugin")
        + "\n"
        + OBJ.replace("arguments", "parameters")
        + _tag("action_end"),
        '<minimax:tool_call>\n<invoke name="shell">\n<parameter name="command">'
        + CMD
        + "</parameter>\n</invoke>\n</minimax:tool_call>",
        "<start_function_call>call:shell{command:<escape>" + CMD + "<escape>}<end_function_call>",
        '<function_calls>shell(command="' + CMD + '")</function_calls>',
        '<function_calls>\nshell(command="' + CMD + '")\n</function_calls>',
    ],
)
def test_formats_read(text):
    assert same_or_refused(_read(text_calls([text])), [SHELL])


def test_minimax_two_calls_and_two_objects():
    two = '<minimax:tool_call><invoke name="a"><parameter name="x">1</parameter></invoke>'
    two += '<invoke name="shell"><parameter name="command">' + CMD + "</parameter></invoke>"
    assert _read(text_calls([two + "</minimax:tool_call>"])) == [("a", {"x": "1"}), SHELL]
    seq = "<tool_calls>\n" + OBJ + "\n" + OBJ.replace("shell", "b") + "\n</tool_calls>"
    assert text_calls([seq]) == [SHELL, ("b", {"command": CMD})]


def test_functiongemma_scalars_and_unreadable():
    ok = "<start_function_call>call:f{n:3,flag:true,s:<escape>a, b<escape>}<end_function_call>"
    assert same_or_refused(_read(text_calls([ok])), [("f", {"n": 3, "flag": True, "s": "a, b"})])
    nested = "<start_function_call>call:f{o:{x:1}}<end_function_call>"
    assert same_or_refused(text_calls([nested]), [("f", _UNPARSED)])


@pytest.mark.parametrize(
    "text",
    [
        "<minimax:tool_call>shell(rm -rf build)</minimax:tool_call>",
        _tag("action_start") + _tag("interpreter") + "import os" + _tag("action_end"),
        "<start_function_call>call:shell rm<end_function_call>",
        "<start_function_call>shell(rm)<end_function_call>",
        "<function_calls>shell(command=</function_calls>",
        "<tool_calls>run(shell)</tool_calls>",
        "<tool_calls>```json\n" + LIST + "\n```</tool_calls>",
        "<longcat_tool_call>" + _tag("x") + "</longcat_tool_call>",
        '<invoke name="sh ell"></invoke>',
    ],
)
def test_unreadable_markup_is_refused(text):
    assert BROKEN in text_calls([text])


# r35 review: a closed body that does not open like a call is prose naming the format.
@pytest.mark.parametrize(
    "text",
    [
        "Models write <function_call> tags.",
        "Wrap it in <tool_calls> like so.",
        "Jamba wraps calls in <tool_calls> and </tool_calls> tags.",
        "MiniMax M2 uses <minimax:tool_call> ... </minimax:tool_call> blocks.",
        "FunctionGemma emits <start_function_call> then <end_function_call>.",
        "OLMo 3 puts calls between <function_calls> and </function_calls> tags.",
        "LongCat uses <longcat_tool_call> and </longcat_tool_call>.",
        "<minimax:tool_call>rm -rf build</minimax:tool_call>",
        "<start_function_call>shell rm<end_function_call>",
        "<tool_calls>run shell</tool_calls>",
    ],
)
def test_prose_naming_a_format_is_not_a_call(text):
    assert text_calls([text]) == []


@pytest.mark.parametrize(
    "text",
    [
        "The " + _tag("tool_call") + " token opens a call.",
        "InternLM2 marks actions with " + _tag("action_start") + " and " + _tag("action_end") + ".",
    ],
)
def test_prose_quoting_a_raw_special_token_is_refused(text):
    assert refused(text_calls([text]))  # 0.26.0: no format reader clears a raw special token


# r35 review: vLLM's xlam parser reads a plain ``` block as it reads ```json.
@pytest.mark.parametrize(
    "text",
    [
        "Sure.\n```\n" + LIST + "\n```",
        "```\n" + OBJ + "\n```",
        "Plan first.\n```python\nx = 1\n```\nThen:\n```\n" + LIST + "\n```",
    ],
)
def test_xlam_plain_fence_read(text):
    assert SHELL in text_calls([text])


@pytest.mark.parametrize(
    "text",
    [
        "Run:\n```\nls -la\n```",
        "Data:\n```\n" + '[{"id": 1}, {"name": "Alice"}]' + "\n```",
        "Config:\n```\n" + '{"name": "app", "version": "1.0"}' + "\n```",
        "Code:\n```\nf(arguments={'a': 1})\n```",
    ],
)
def test_plain_fence_of_ordinary_code_passes(text):
    assert text_calls([text]) == []


def test_xlam_plain_fence_in_prose_counts_only_known_names():
    text = "An example:\n```\n" + LIST + "\n```\nthat is all."
    assert text_calls([text], known=["search"]) == []
    assert text_calls([text], known=["shell"]) == [SHELL]


def test_functiongemma_many_args_is_linear():
    # Each argument used to copy the rest of the body (body[pos:]): quadratic.
    # 200k arguments: about 0.6 s linear, over 20 s as it was.
    body = ",".join(f"a{n}:1" for n in range(200_000))
    text = "<start_function_call>call:f{" + body + "}<end_function_call>"
    with cpu_budget(3, "functiongemma args"):
        calls = text_calls([text])
    assert calls  # read or refused (FunctionGemma has no reader since 0.26.0)
