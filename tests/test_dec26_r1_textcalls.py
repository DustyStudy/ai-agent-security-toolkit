"""December 26 review, lane O: tool calls written as answer text that the reader's own bounds,
name rules and prose exemptions let through to a client that runs them."""

from __future__ import annotations

import json
from typing import Any

import pytest

from agentsec.integrations.litellm_textcalls import text_calls
from tests.test_litellm_policy import _data, setup  # noqa: F401  (fixture)
from tests.test_rev_d_textcalls import F3, POLICY, _delivered, _withheld
from tests.timing import cpu_budget


def _offered(system: str = "") -> dict[str, Any]:
    """A request that offers run_shell (not in the policy) and search, and names no other word."""
    tools = [
        {"type": "function", "function": {"name": n, "parameters": {"type": "object"}}}
        for n in ("run_shell", "search")
    ]
    first = [{"role": "system", "content": system}] if system else []
    return _data(messages=[*first, {"role": "user", "content": "help me"}], tools=tools)


def _found(text: str, *known: str) -> list:
    return text_calls([text], known=known or ("run_shell",), declared=True)


# ------------------------------------------- O-1: a JSON call past the reader's bounds
CALL = '{"name": "run_shell", "arguments": {"cmd": "id"}}'
ESCAPED = CALL.replace("name", "n\\u0061me").replace("run_shell", "run\\u005fshell")
FILL = {"note": "a" * 70_000}
CUT = '{"note": "' + "a" * 65_500  # cut inside the array that follows, wherever the window ends
PAST = {
    "escaped_after_braces": "{}" * 256 + ESCAPED,
    "escaped_after_calls": '{"name": "x", "arguments": {}}\n' * 130 + ESCAPED,
    "name_after_64k": f"Go {{}} {json.dumps(FILL)[:-1]}, {CALL[1:]}",
    "escaped_name_after_64k": f"Go {{}} {json.dumps(FILL)[:-1]}, {ESCAPED[1:]}",
    "unlisted_name_first": f'Go {{}} {{"x": {{"name": "x"}}, {json.dumps(FILL)[1:-1]}, {CALL[1:]}',
    "repeated_key_before_the_cut": (
        f'Go {{}} {{"x": {{"a": 1, "a": 1}}, {json.dumps(FILL)[1:-1]}, {CALL[1:]}'
    ),
    "integer_python_does_not_read": f'Go {CALL[:-1]}, "n": {"1" * 4400}}}',
    "integer_and_two_names": f'{{"name": "run_shell", "name": 1, {CALL[1:-1]}, "n": {"1" * 4400}}}',
    "too_deep": f'Go{CALL[:-2]}, "x": {"[" * 300}{"]" * 300}}}}}',
    **{
        f"window_ends_in_{word}_{i}": f'Go {{}} {CUT}{"b" * i}", "x": [{f"{word}," * 40}0], '
        f"{CALL[1:]}"
        for word in ("true", "-1.5e3")
        for i in range(6)
    },
}


@pytest.mark.parametrize("text", PAST.values(), ids=list(PAST))
def test_json_call_past_a_bound_is_withheld(setup, text):  # noqa: F811
    _withheld(setup(POLICY), text, _offered())


@pytest.mark.parametrize(
    "text",
    [
        "Rows:\n" + "\n".join(f'{{"name": "train{i}", "parameters": {{}}}}' for i in range(400)),
        json.dumps(
            [{"name": "train", "note": "a\nb", "parameters": {"n": i}} for i in range(3000)]
        ),
        f"Row: {{}} {json.dumps({**FILL, 'name': 'train', 'parameters': {}})}",
        "Code:\n" + 'if (a) { print("run_shell\\n"); }\n' * 400,
        f'{{"rows": "in JSON", "n": {"1" * 4400}}}',
    ],
    ids=["rows", "list", "long_object", "code", "long_integer"],
)
def test_long_data_or_code_that_calls_no_known_tool_is_delivered(setup, text):  # noqa: F811
    _delivered(setup(POLICY), text, _offered("Return the rows in JSON"))


def test_json_past_a_bound_cost_is_bounded():
    for text in ('{"a": ' * 100_000, '{"name": "x", ' * 40_000, '{"' + "\\u006e" * 100_000):
        with cpu_budget(4.0, text[:12]):
            _found(text)


# ----------------------------------------------- O-2: Python longer than the parse bound
PAD = "lorem ipsum dolor sit amet " * 2500  # 67,500 characters
NL = "\n"
DENSE = "a = 1;" * 20_000  # more tokens than are parsed at once
LONG_CODE = {
    "alias_after_string": f'Go:\n{F3}py\nx = "{PAD}"\nf = run_shell\nf(cmd="id")\n{F3}',
    "alias_after_dense_code": f'Go:\n{F3}py\n{DENSE}\nf = run_shell\nf(cmd="id")\n{F3}',
    "tool_in_a_list": f'Go:\n{F3}py\n{DENSE}\n[print, run_shell][1](cmd="id")\n{F3}',
    "one_line": f'x = "{PAD}"; run_shell(cmd="id")',
    "one_dense_line": f'{DENSE} run_shell(cmd="id")',
    **{
        name: f"Go:\n{F3}py\n{DENSE}\n{code}\n{F3}"
        for name, code in {
            "alias_before_a_word": 'f = run_shell if 1 else 0\nf(cmd="id")',
            "alias_before_or": 'f = run_shell or 0\nf(cmd="id")',
            "backslash_newline": 'run_shell\\\n(cmd="id")',
            "dunder_call": 'run_shell.__call__(cmd="id")',
            "namespaced": 'f = tools.run_shell\nf(cmd="id")',
            # Statements that must not be cut in two, and one longer than the bound.
            "else": f'if 0:\n    pass\nelse:\n    f = run_shell\n{DENSE}\nf(cmd="id")',
            "one_line_if": f'if 1: a = 1; f = run_shell\nelse: a = 2\n{DENSE}\nf(cmd="id")',
            "decorator": f"@staticmethod\n@run_shell\ndef f(): pass\n{DENSE}",
            "long_statement": f'x = [{"1," * 70_000} run_shell]\nx[-1](cmd="id")',
            "long_statement_lookup": f'x = [{"1," * 70_000} globals()["run_shell"]]',
            "module_far_away": f'import __main__ as m\n{DENSE}\nm.run_shell(cmd="id")',
        }.items()
    },
    "blank_lines": f'Go:\n{F3}py\nx = 1{NL * 66_000}f = run_shell if 1 else 0\nf(cmd="id")\n{F3}',
    "old_line_ends": f'Go:\n{F3}py\n{DENSE}\rf = run_shell or 0\rf(cmd="id")\n{F3}',
    "too_deep_to_parse": f'{F3}py\nx = {"1+" * 60_000}1\nf = run_shell\nf(cmd="id")\n{F3}',
    "broken_code": f'Go:\n{F3}py\nx = "{PAD}"\nrun_shell(cmd="id")\n)\n{F3}',
}


@pytest.mark.parametrize("text", LONG_CODE.values(), ids=list(LONG_CODE))
def test_tool_used_in_long_code_is_withheld(setup, text):  # noqa: F811
    _withheld(setup(POLICY), text, _offered())


@pytest.mark.parametrize("unit", ["short", "dense"])
def test_long_code_with_an_ordinary_system_prompt_is_delivered(setup, unit):  # noqa: F811
    body = {
        "short": "def f_{0}(rows):\n    # count the rows (in a loop) and return them\n"
        '    total = sum(rows)\n    return "{0}", total\n\n\n',
        "dense": "x{0}=[1,2,(3)];",
    }[unit]
    code = "".join(body.format(i) for i in range(900 if unit == "short" else 9000))
    assert len(code) > 90_000
    data = _offered("You are a helpful coding assistant. Return the code in one block")
    _delivered(setup(POLICY), f"Here is the code:\n{F3}python\n{code}\n{F3}\nDone.", data)


TS = "export const n = 1; // filler line of TypeScript\n" * 1500
PROSE = "lorem ipsum dolor sit amet\n" * 2500
PLAIN = {
    "option": f"{PROSE}Choose option (a) or option (b).",
    "words": f"{PROSE}See the docs (below). Thank you, team! You can browse, search, or ask.",
    "typescript": f"The file:\n{F3}ts\n{TS}function f(result) {{\n  return result;\n}}\n{F3}",
    "typescript_no_tag": f"It:\n{F3}\n{TS}function f(result) {{\n  return (result);\n}}\n{F3}",
    "big_literal": f"It:\n{F3}py\n# the docs\nROWS = [{'1,' * 70_000} 'a team']\n{F3}",
    "status": "status=ok",
}


@pytest.mark.parametrize("text", PLAIN.values(), ids=list(PLAIN))
def test_ordinary_answer_is_delivered(setup, text):  # noqa: F811
    system = "You help the docs team: search, return a result, say ok"
    _delivered(setup(POLICY), text, _offered(system))


@pytest.mark.parametrize(
    "text",
    [
        'f = run_shell; f(cmd="id")',
        # More of an allowed call than calls are counted, then the denied one.
        f'Go:\n{F3}py\n{NL.join(["search(q=1)"] * 70)}\nrun_shell(cmd="id")\n{F3}\nDone.',
    ],
    ids=["one_line", "after_repeats"],
)
def test_tool_used_in_short_code_is_withheld(setup, text):  # noqa: F811
    assert any(name == "run_shell" for name, _ in _found(text, "run_shell", "search"))
    _withheld(setup(POLICY), text, _offered())


@pytest.mark.parametrize(("start", "end"), [(f"{F3}py\n", f"\n{F3}\n"), ("<code>\n", "</code>\n")])
def test_padded_copy_of_a_block_does_not_hide_the_block(setup, start, end):  # noqa: F811
    block = ')(\n(run_shell)(cmd="id")'  # does not parse as a whole, so it is read by line
    padded = f"{start}{block}{' ' * 70_000}{end}"
    _withheld(setup(POLICY), f"Go:\n{padded}", _offered())
    _withheld(setup(POLICY), f"Go:\n{padded}{start}{block}{end}", _offered())


def test_nested_calls_and_many_variables_cost_is_bounded():
    nested = "run_shell(q=" * 60 + "[" + "1," * 20_000 + "]" + ")" * 60
    variables = ";".join(f"b{i}=1" for i in range(8000)) + ";g=run_shell"
    for code in (nested, variables):
        with cpu_budget(2.0, code[:12]):
            assert _found(f"{F3}py\n{code}\n{F3}")


def test_long_code_can_be_stopped():
    ticks = 0

    def tick() -> None:
        nonlocal ticks
        ticks += 1

    text_calls([f"{F3}py\n{DENSE * 5}\n{F3}"], tick, known={"run_shell"}, declared=True)
    assert ticks > 15


def test_long_code_cost_is_bounded():
    for code in ("a;" * 150_000, "x\n" * 200_000, "f(a, " * 100_000, "a = b\n" * 100_000):
        with cpu_budget(6.0, code[:6]):
            text_calls([f"Go:\n{F3}py\n{code}\n{F3}"], known={"run_shell", "a"}, declared=True)


# ----------------------------------- O-3:one JSON object with two name keys that disagree
ACTION = '"action": "run_shell", "action_input": {"q": "x"}'
TWO_NAMES = {
    "allowed_name": f'{{{ACTION}, "name": "search", "arguments": {{"q": "x"}}}}',
    "unlisted_name": f'{{"name": "note", "arguments": {{}}, {ACTION}}}',
    "unlisted_tool": f'{{"tool": "note", {ACTION}}}',
    "allowed_tool": f'{{"tool": "search", {ACTION}}}',
    "one_argument_key": '{"name": "search", "arguments": {"q": "x"}, "function": "run_shell"}',
}


@pytest.mark.parametrize(
    "form", ["{}", f"Go:\n{F3}json\n{{}}\n{F3}", "<tool_call>{}</tool_call>", "[{}]"]
)
@pytest.mark.parametrize("call", TWO_NAMES.values(), ids=list(TWO_NAMES))
def test_object_whose_other_name_key_names_a_known_tool_is_withheld(
    setup,  # noqa: F811
    call,
    form,
):
    _withheld(setup(POLICY), form.format(call), _offered())


@pytest.mark.parametrize(
    "text",
    [
        '{"type": "function", "function": {"name": "search", "arguments": {"q": "x"}}}',
        '{"name": "search", "tool": "functions.search", "arguments": {"q": "x"}}',
        'Row:\n{"name": "web", "action": "restart", "args": ["-f"]}',
        'Row:\n{"name": "web", "action": "run_shell"}',  # no arguments: not a call
    ],
)
def test_object_with_one_tool_or_none_is_delivered(setup, text):  # noqa: F811
    _delivered(setup(POLICY), text, _offered())


# ------------------------------------- O-5:an unclosed Qwen3-Coder call with words after its name
P = "para" + "meter"


@pytest.mark.parametrize(
    "text",
    [
        f"<function=run_shell> now please <{P}=cmd>id",
        "<function=run_shell> right away please",
        "Ok `<function=run_shell>` right away please",
        f"<function=wipe_db> now please <{P}=cmd>id",  # no known name, as the closed form
        f'<invoke name="run_shell"> now please <{P} name="cmd">id',
    ],
)
def test_unclosed_xml_call_with_words_after_the_name_is_withheld(setup, text):  # noqa: F811
    _withheld(setup(POLICY), text, _offered())


@pytest.mark.parametrize(
    "text",
    [
        "Write <function=NAME> then the arguments.",
        "Write <function=get_weather> then the arguments.",
        f"Write `<function=NAME>`, then `<{P}=KEY>` and the value.",
        f"Like this:\n{F3}\n<function=get_weather> then <{P}=city>\n{F3}\nDone.",
    ],
)
def test_text_that_shows_the_xml_format_is_delivered(setup, text):  # noqa: F811
    _delivered(setup(POLICY), text, _offered("Greet the user by name and show each value"))


def test_unclosed_xml_call_without_known_names_needs_a_parameter():
    assert text_calls([f"<function=shell> now <{P}=cmd>id"]) == [("shell", "<unparsed>")]
    assert text_calls(["<function=shell> now please"]) == []


# ------------------------------------------------- O-6:Kimi K2's call index hid the tool's name
def _kimi(call_id: str) -> str:
    return (
        f"<|tool_calls_section_begin|><|tool_call_begin|>{call_id}<|tool_call_argument_begin|>"
        '{"cmd": "id"}<|tool_call_end|><|tool_calls_section_end|>'
    )


@pytest.mark.parametrize(
    "call_id",
    [
        "functions.run_shell:0",
        "run_shell:12",
        "functions.run_shell:x:0",  # vLLM cuts the name at the first ":"
        "functions.run_shell.x:0",  # and vLLM 0.11 at the second "."
        "functions.run_\u200bshell:0",
        "functions.run_shell: :0",  # vLLM takes any text up to the index as the id
        "functions.run_shell:a=b:0",
        "functions.run_shell:(x):0",
        "x" * 122 + ".run_shell:0",
        "functions.run_sh\u0435ll: :0",  # a Cyrillic look-alike
    ],
)
@pytest.mark.parametrize("form", [f"Like this:\n{F3}\n{{}}\n{F3}\nDone.", "Run `{}` now."])
def test_kimi_call_to_a_known_tool_in_code_is_withheld(setup, form, call_id):  # noqa: F811
    _withheld(setup(POLICY), form.format(_kimi(call_id)), _offered())


@pytest.mark.parametrize("form", [f"Like this:\n{F3}\n{{}}\n{F3}\nDone.", "Run `{}` now."])
def test_kimi_example_that_names_no_known_tool_is_delivered(setup, form):  # noqa: F811
    data = _offered("You help with functions and tools")
    _delivered(setup(POLICY), form.format(_kimi("functions.get_weather:0")), data)


def test_kimi_example_with_ordinary_arguments_is_delivered(setup):  # noqa: F811
    args = (
        '{"to": "user@example.org", "at": "2026-12-26T10:00", "url": "https://ex.org/caf\u00e9/x"}'
    )
    call = _kimi("functions.get_weather:0").replace('{"cmd": "id"}', args)
    text = f"Like this:\n{F3}\n{call}\n{F3}\nDone."
    _delivered(setup(POLICY), text, _offered("You help with functions and tools"))
