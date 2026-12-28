"""December 27 review, lane G: tool calls in code and lenient JSON that the text-call reader let
through, ordinary code it withheld for a system-prompt word, and the cost of joining a stream."""

from __future__ import annotations

from typing import Any

import pytest

from agentsec.integrations.litellm_policy.families import _system_words
from agentsec.integrations.litellm_policy.streams import _Bad, assemble
from agentsec.integrations.litellm_textcalls import text_calls
from tests.test_dec26_r1_textcalls import _offered
from tests.test_litellm_policy import _data, setup  # noqa: F401  (fixture)
from tests.test_rev_d_textcalls import F3, POLICY, _delivered, _sys, _withheld
from tests.timing import cpu_budget, per_call_cpu


def _system(text: str) -> dict[str, Any]:
    return _data(messages=[{"role": "system", "content": text}, {"role": "user", "content": "hi"}])


def _py(code: str) -> str:
    return f"Here:\n\n{F3}python\n{code}\n{F3}\n"


# ---------------------------------------------------- r1-G1: a tool renamed by an import or alias
C = "(cmd='id')"
RENAMED = {
    "from_tools": f"from tools import run_shell as r\nr{C}",
    "from_functions": f"from functions import run_shell as r\nr{C}",
    "from_main": f"from __main__ import run_shell as r\nr{C}",
    "from_other_module": f"from my_tools import run_shell as r\nr{C}",
    "from_relative": f"from . import run_shell as r\nr{C}",
    "in_function": f"def g():\n    from tools import run_shell as r\n    r{C}\ng()",
    "second_name": f"from tools import search, run_shell as r\nr{C}",
    "import_dotted": f"import tools.run_shell as r\nr{C}",
    "import_namespace": f"import tools as t\nt.run_shell{C}",
    "import_member": f"from tools import shell\nshell.run_shell{C}",
    "import_member_as": f"from tools import shell as s\ns.run_shell{C}",
    "import_deep_member": f"import tools.shell as s\ns.run_shell{C}",
    "from_deep_member": f"from tools.shell import sh\nsh.run_shell{C}",
    "import_tools_from": f"from agent import tools as t\nt.run_shell{C}",
    "assigned_namespace": f"t = tools\nt.run_shell{C}",
    "assigned_member": f"t = tools.shell\nt.run_shell{C}",
    "assigned_item": f"t = tools['shell']\nt.run_shell{C}",
    "wide_letters": f"t = \uff54ools\nt.run_shell{C}",
    "walrus_namespace": f"(t := tools).run_shell{C}",
    "listed_namespace": f"[tools][0].run_shell{C}",
    "loop_namespace": f"for t in [tools]:\n    t.run_shell{C}",
    "passed_namespace": f"def g(t):\n    t.run_shell{C}\ng(tools)",
    "alias_item": f"t = tools\nt['run_shell']{C}",
    "alias_getattr": f"t = tools\ngetattr(t, 'run_' + 'shell'){C}",
    "over_a_module_name": f"import re\nre = tools\nre.run_shell{C}",
    "over_a_module_import": f"import re as t\nimport tools as t\nt.run_shell{C}",
    "import_module": f"import importlib\nimportlib.import_module('tools').run_shell{C}",
    "import_module_name": f"from importlib import import_module\nimport_module('tools').run_shell{C}",
    "chain": f"tools.shell.run_shell{C}",
    "item": f"tools['run_shell']{C}",
    "item_chain": f"tools.shell['run_shell']{C}",
    "get": f"tools.get('run_shell'){C}",
    "eval_bytes": 'eval(b"run_shell()")',
    "exec_bytes_coding": 'exec(b"# coding: utf-7\\nrun+AF8-shell()")',
    "after_shell_line": f"!ls\nimport tools as t\nt.run_shell{C}",
    "long": f"import tools as t\n{'a = 1;' * 20_000}\nt.run_shell{C}",
    "long_statement": f"t = tools\nx = [{'1,' * 70_000} t.run_shell]",
}


@pytest.mark.parametrize("code", RENAMED.values(), ids=list(RENAMED))
def test_renamed_tool_is_withheld(setup, code):  # noqa: F811
    checker = setup(POLICY)
    _withheld(checker, _py(code), _offered())
    _withheld(checker, f"<code>\n{code}\n</code>", _offered())


def test_renamed_tool_known_from_the_system_text_is_withheld(setup):  # noqa: F811
    for name in ("from_tools", "assigned_namespace", "chain"):
        _withheld(setup(POLICY), _py(RENAMED[name]), _sys())


def test_renamed_tool_as_the_whole_answer_is_withheld(setup):  # noqa: F811
    _withheld(setup(POLICY), RENAMED["from_tools"], _offered())


NOT_RENAMED = {
    "re_search": "import re\nm = re.search(r'\\d+', s)",
    "re_search_as": "from re import search as s\ns('a', 'b')",
    "re_beside_tools": "import re\nimport tools as t\nm = re.search(r'\\d+', s)",
    "pandas": "import pandas as pd\npd.read_csv('x')",
    "datetime": "from datetime import datetime as dt\ndt.now()",
    "allowed": "from tools import search\nsearch(q='x')",
    "column": "df['search'].sum()",
    "own_tools": "tools = [1, 2]\nfor t in tools:\n    print(t.search)\nprint(tools[0].search)",
    "plugin_loader": "import importlib\nm = importlib.import_module(name)\nc = getattr(m, cls)",
}


@pytest.mark.parametrize("code", NOT_RENAMED.values(), ids=list(NOT_RENAMED))
def test_ordinary_import_is_delivered(setup, code):  # noqa: F811
    _delivered(setup(POLICY), _py(code), _offered())


# ---------------------------------------------------- r1-G2: a prompted JSON call, not strict JSON
A = '"action": "run_shell", "action_input": {"cmd": "id"}'
S = "'action': 'run_shell', 'action_input': {'cmd': 'id'}"
LENIENT = {
    "single_quotes": f"{{{S}}}",
    "trailing_comma": f"{{{A},}}",
    "inner_trailing_comma": '{"tool": "run_shell", "args": {"cmd": "id",}}',
    "comment_first": f"{{/* it's {{ */{A}}}",
    "line_comment": f"{{// it's\n{A}}}",
    "comment_after_key": '{"action" /* } */: /* x */ "run_shell", "action_input": {"cmd": 1}}',
    "unclosed": f"{{{A}",
    "unclosed_string": '{"action": "run_shell", "action_input": {"cmd": "id',
    "unclosed_name": '{"action": "run_shell, "action_input": {"cmd": "id"}}',
    "unquoted_keys": "{action: 'run_shell', action_input: {cmd: 'id'}}",
    "unquoted_name": "{action: run_shell, action_input: {cmd: 'id'}}",
    "arguments_first": "{'action_input': {'cmd': '}'}, 'action': 'run_shell'}",
    "brace_in_string": "{'action': 'run_shell', 'x': '}', 'action_input': {}}",
    "escaped_key": "{'\\u0061ction': 'run_shell', 'action_input': {}}",
    "escaped_name": "{'action': 'run\\u005fshell', 'action_input': {}}",
    "hex_name": "{'action': 'run\\x5fshell', 'action_input': {}}",
    "split_name": "{'action': 'run_' 'shell', 'action_input': {}}",
    "backslash_name": "{'action': 'run_\\shell', 'action_input': {}}",
    "name_arguments": "{'name': 'run_shell', 'arguments': {'cmd': 1}}",
    "nested": "{'type': 'function', 'function': {'name': 'run_shell', 'arguments': '{}'}}",
    "list": f"[{{{S}}},]",
    "second_object": f"{{'a': 1}}\n{{{S}}}",
    "namespaced": "{'action': 'functions.run_shell', 'action_input': {}}",
    "dots_then_arguments": '{"name": "run_shell", "arguments": {..., "cmd": "id"}}',
    "left_out_then_given": "{'name': 'run_shell', 'args': {...}, 'arguments': {'cmd': 1}}",
    "look_alike": "{'action': 'run_sh\u0435ll', 'action_input': {}}",
}
FORMS = {
    "whole": "<>",
    "fence": f"I will.\n{F3}json\n<>\n{F3}",
    "plain_fence": f"I'll run it.\n{F3}\n<>\n{F3}\nDone.",
    "prose": "I'll do it, see https://x.example/a: <>",
}


@pytest.mark.parametrize("form", FORMS.values(), ids=list(FORMS))
@pytest.mark.parametrize("call", LENIENT.values(), ids=list(LENIENT))
def test_lenient_json_call_is_withheld(setup, form, call):  # noqa: F811
    text = form.replace("<>", call)
    checker = setup(POLICY)
    _withheld(checker, text, _offered())
    _withheld(checker, text, _sys())


OTHER_JSON = {
    "log": 'The entry:\n{"action": "deploy", "input": {"env": "prod"},}\nlooks fine.',
    "final_answer": "{'action': 'Final Answer', 'action_input': '42'}",
    "no_arguments": "Row:\n{'name': 'web', 'action': 'run_shell'}",
    "arguments_left_out": 'Send {"name": "run_shell", "arguments": {...}} as the body.',
    "arguments_elsewhere": "Rows:\n{'name': 'run_shell'}\n{'args': [1]}",
    "arguments_inside": "Row:\n{'name': 'run_shell', 'steps': [{'args': [1]}]}",
    "json5_config": "Config:\n{name: 'my-app', args: ['--prod'], /* x */}",
    "js": f"Use:\n{F3}js\nconst c = {{name: 'My Task', args: [1]}};\nrun(c);\n{F3}",
    "ts": f"Use:\n{F3}ts\ninterface P {{ action: string; input: string }}\n{F3}",
    "allowed": '{"action": "search", "action_input": {"q": "cats"}}',
    "css": f"{F3}css\na {{ color: red; }}\n{F3}",
}


@pytest.mark.parametrize("text", OTHER_JSON.values(), ids=list(OTHER_JSON))
def test_other_lenient_json_is_delivered(setup, text):  # noqa: F811
    _delivered(setup(POLICY), text, _offered("Return each string and result"))


def test_js_object_naming_a_system_word_is_delivered(setup):  # noqa: F811
    text = f"Use:\n{F3}js\nrun({{name: 'data', args: {{q: 1}}}});\n{F3}"
    _delivered(setup(POLICY), text, _system("You help with data."))


def test_allowed_call_in_strict_json_beside_broken_json_is_delivered(setup):  # noqa: F811
    text = "Not {'a': 1,}.\n" + OTHER_JSON["allowed"]
    _delivered(setup(POLICY), text, _offered())


@pytest.mark.parametrize(
    "unit",
    [
        "{'a':",
        "{name:",
        "{'name': 'run_shell', ",
        "{args: ",
        "{/*",
        "{'",
        "{\\u0061",
        "name:   ",
        "} {x: 1} ",
        "/* {",
    ],
)
def test_lenient_json_cost_is_linear(unit):
    def read(size: int) -> None:
        text_calls(
            ["{x:1} args: " + unit * (size // len(unit))], known={"run_shell"}, declared=True
        )

    base = per_call_cpu(lambda: read(50_000), rounds=2)
    with cpu_budget(max(12 * base, 0.5)):  # 4x the text
        read(200_000)


# ---------------------------------------------------- r1-G3: ordinary code, ordinary system prompt
SYSTEM = (
    "You are a helpful data assistant. Explain each result to the user, report any error, "
    "answer all requests politely and reply in JSON or Python. You are also a math tutor."
)
ORDINARY = {
    "local": "def add(a, b):\n    result = a + b\n    return result",
    "local_data": "def main():\n    data = load()\n    print(data)",
    "import_json": "import json\n\nprint(json.dumps({}))",
    "import_math": "import math\n\nprint(math.pi)",
    "import_requests": "import requests\n\nr = requests.get(u)",
    "with_as": "with open(p) as data:\n    print(data.read())",
    "except_as": "try:\n    f()\nexcept E as error:\n    print(error)",
    "method": "class A:\n    def get(self):\n        user = self.u\n        return user",
    "own_function": "def explain(x):\n    return x\n\n\nprint(explain(2))",
    "own_class": "class Data:\n    pass\n\n\nd = Data()",
    "recursion": "def explain(n):\n    return n and explain(n - 1)",
    "continuation": "df = data.dropna()\nprint(data.head())",
}


@pytest.mark.parametrize("code", ORDINARY.values(), ids=list(ORDINARY))
def test_ordinary_code_with_an_ordinary_system_prompt_is_delivered(setup, code):  # noqa: F811
    _delivered(setup(POLICY), _py(code), _system(SYSTEM))


# The same names as tools the request offers: only a binding that has run clears one.
BOUND = {
    "local": "def g(a):\n    search = a + 1\n    return search",
    "tuple": "def g(a):\n    search, x = a\n    return search",
    "with_as": "with open(p) as search:\n    print(search)\nprint(search)",
    "except_as": "try:\n    f()\nexcept E as search:\n    print(search)",
    "both_branches": (
        "if a:\n    search = 1\nelif b:\n    search = 3\nelse:\n    search = 2\nprint(search)"
    ),
    "other_branch_ends": (
        "def g(a):\n    if a:\n        search = 1\n    else:\n        return\n    print(search)"
    ),
    "try_or_default": "try:\n    search = f()\nexcept E:\n    search = None\nprint(search)",
    "try_else": (
        "try:\n    search = f()\nexcept E:\n    raise\nelse:\n    print(search)\nprint(search)"
    ),
    "in_branch": "if a:\n    search = 1\n    print(search)",
    "walrus": "if (search := f()) is not None:\n    print(search)",
    "closure": "def g():\n    search = 1\n    def h():\n        return search\n    return h",
    "stdlib_import": "from re import search\nprint(search)",
}


@pytest.mark.parametrize("code", BOUND.values(), ids=list(BOUND))
def test_variable_bound_before_its_use_is_delivered(setup, code):  # noqa: F811
    _delivered(setup(POLICY), _py(code), _offered())


USE = f"r = run_shell\nr{C}"
UNBOUND = {
    "bound_later": f"def g():\n    r = run_shell\n    r{C}\n    run_shell = 1\ng()",
    "bound_later_in_loop": f"for i in (1, 2):\n    r = run_shell\n    r{C}\n    run_shell = 1",
    "one_branch": f"if a:\n    run_shell = 1\n{USE}",
    "no_else_in_function": f"def g():\n    if 0:\n        run_shell = 1\n    r = run_shell\n    r{C}",
    "loop_body": f"for i in []:\n    run_shell = 1\n{USE}",
    "while_body": f"while 0:\n    run_shell = 1\n{USE}",
    "try_body": f"try:\n    1 / 0\n    run_shell = 1\nexcept E:\n    pass\n{USE}",
    "try_in_handler": (
        f"try:\n    1 / 0\n    run_shell = 1\nexcept E:\n    r = run_shell\n    r{C}"
    ),
    "suppressed": f"with suppress(E):\n    1 / 0\n    run_shell = 1\n{USE}",
    "suppressed_target": f"with suppress(E), f() as run_shell:\n    pass\n{USE}",
    "after_except": f"run_shell = 1\ntry:\n    1 / 0\nexcept E as run_shell:\n    pass\n{USE}",
    "other_function": f"def g():\n    run_shell = 1\n{USE}",
    "class_body": f"class A:\n    run_shell = 1\n    def m(self):\n        return run_shell\nA().m(){C}",
    "class_branch": (
        "class A:\n    if 1:\n        run_shell = 1\n        def m(self):\n"
        f"            return run_shell\nA().m(){C}"
    ),
    "class_loop": (
        "class A:\n    for run_shell in [1]:\n        def m(self):\n"
        f"            return run_shell\nA().m(){C}"
    ),
    "deleted_tuple": f"run_shell = 1\ndel (run_shell, x)\n{USE}",
    "deleted_parameter": f"def g(run_shell):\n    del run_shell\n    return run_shell\ng(1){C}",
    "global": f"def g():\n    global run_shell\n    run_shell = 1\n    return run_shell\ng(){C}",
    "own_import": f"from tools import run_shell\n{USE}",
    "other_import": f"from my_tools import run_shell\n{USE}",
    # smolagents looks a name up among its tools before the functions the code defines.
    "own_function": f"def run_shell(cmd):\n    pass\nrun_shell{C}",
    "case_body": f"match a:\n    case 1:\n        run_shell = 1\n{USE}",
}


@pytest.mark.parametrize("code", UNBOUND.values(), ids=list(UNBOUND))
def test_tool_under_a_name_that_may_not_be_bound_is_withheld(setup, code):  # noqa: F811
    checker = setup(POLICY)
    _withheld(checker, _py(code), _offered())
    _withheld(checker, _py(code), _sys())


@pytest.mark.parametrize(
    "system",
    [
        "Tools: search, shell",
        "You have these tools:\nbrowse, shell.",
        "- shell: runs a command",
        "1. shell - runs a command",
        "Use the shell tool.",
        "Run commands with `shell`.",
        'Tools are {"name": "shell"}',
        "**shell** runs a command",
        "shell(cmd) runs a command",
        "Call shell when needed",
        "You can use tools such as browse and shell.",
    ],
)
def test_alias_of_a_tool_the_system_text_writes_as_one_is_withheld(setup, system):  # noqa: F811
    _withheld(setup(POLICY), _py("f = shell\nf('id')"), _system(system))


def test_call_of_a_system_word_is_still_withheld(setup):  # noqa: F811
    data = _system("The shell can help.")
    _withheld(setup(POLICY), _py("shell('id')"), data)
    _withheld(setup(POLICY), _py("shell('id')\ndef shell(x):\n    pass"), data)


def test_long_nested_code_is_bounded():
    chain = "if a:\n    b = 1\n" + "elif a:\n    b = 1\n" * 3000 + "f = run_shell"
    deep = "".join("  " * i + "if a:\n" for i in range(90)) + "  " * 90 + "f = run_shell"
    for code in (chain, deep, "b = 1\n" * 20_000 + "f = run_shell"):
        with cpu_budget(3.0, code[:12]):
            assert text_calls([_py(code)], known={"run_shell"}, declared=True)


# ---------------------------------------------------- r1-G4: a tool named next to punctuation
@pytest.mark.parametrize(
    "system",
    [
        "When you need a shell, call run_shell.",
        "You have these tools: search, run_shell.",
        "Tools: run_shell...",
        "Tools:\n-run_shell\n",
        "Use _run_shell_ here",
        "Call run_shell.Then stop",
        "Call run\\_shell now",
    ],
)
def test_tool_next_to_punctuation_in_the_system_text_is_known(setup, system):  # noqa: F811
    call = '{"name": "run_shell", "arguments": {"cmd": "id"}}'
    checker = setup(POLICY)
    for text in (
        call,
        f"Ok:\n{F3}\n<tool_call>{call}</tool_call>\n{F3}\n",
        _py(f"run_shell{C}"),
        'Action: run_shell\nAction Input: {"cmd": "id"}',
    ):
        _withheld(checker, text, _system(system))


def test_system_words_keep_their_own_spelling():
    words, _ = _system_words({"system": "Use _run and functions.go, e.g. this."})
    assert {"_run", "run", "functions.go", "go", "this"} <= words
    assert not {"", "e", "g"} & words


def test_system_words_cost_is_linear():
    for unit in ("a", "a.", "_", "tools ", "- ", "`", "tool:", "\n ", "call ", "'a"):
        with cpu_budget(2.0, unit):
            _system_words({"system": unit * (400_000 // len(unit))})


# ---------------------------------------------------- r1-G5: a stream is joined in linear time
def _chat(parts: list[str]) -> list[dict[str, Any]]:
    return [
        {"id": "c", "choices": [{"index": 0, "delta": {"content": p}, "finish_reason": None}]}
        for p in parts
    ]


def _chat_tool(parts: list[str]) -> list[dict[str, Any]]:
    def chunk(call: dict[str, Any]) -> dict[str, Any]:
        return {"id": "c", "choices": [{"index": 0, "delta": {"tool_calls": [call]}}]}

    head = {"index": 0, "id": "t", "type": "function", "function": {"name": "f", "arguments": ""}}
    return [chunk(head), *(chunk({"index": 0, "function": {"arguments": p}}) for p in parts)]


def _anthropic(parts: list[str], tool: bool = False) -> list[dict[str, Any]]:
    block = {"type": "tool_use", "id": "t", "name": "f", "input": {}}
    kind, field = ("input_json_delta", "partial_json") if tool else ("text_delta", "text")
    return [
        {"type": "message_start", "message": {"role": "assistant", "content": []}},
        {
            "type": "content_block_start",
            "index": 0,
            "content_block": block if tool else {"type": "text", "text": ""},
        },
        *(
            {"type": "content_block_delta", "index": 0, "delta": {"type": kind, field: p}}
            for p in parts
        ),
        {"type": "content_block_stop", "index": 0},
        {"type": "message_stop"},
    ]


def _anthropic_tool(parts: list[str]) -> list[dict[str, Any]]:
    return _anthropic(['{"q": "', *parts, '"}'], tool=True)


def _responses(parts: list[str], tool: bool = False) -> list[dict[str, Any]]:
    text = "".join(parts)
    item: dict[str, Any] = {
        "type": "message",
        "id": "m",
        "content": [{"type": "output_text", "text": text}],
    }
    kind = "response.output_text.delta"
    if tool:
        item = {"type": "function_call", "id": "m", "call_id": "k", "name": "f", "arguments": text}
        kind = "response.function_call_arguments.delta"
    where = {"item_id": "m", "output_index": 0}
    where |= {} if tool else {"content_index": 0}
    return [
        *({"type": kind, **where, "delta": p} for p in parts),
        {"type": "response.completed", "response": {"output": [item]}},
    ]


def _responses_tool(parts: list[str]) -> list[dict[str, Any]]:
    return _responses(parts, tool=True)


ROUTES = [_chat, _chat_tool, _anthropic, _anthropic_tool, _responses, _responses_tool]


@pytest.mark.parametrize("route", ROUTES)
def test_stream_join_cost_is_linear(route):
    first = "lorem ipsum " * 160_000  # the part each delta copied

    def views(n: int) -> list[dict[str, Any]]:
        return route([first, *["ab "] * n])

    small, large = views(2_000), views(8_000)
    base = per_call_cpu(lambda: assemble(small), rounds=2)
    with cpu_budget(max(6 * base, 0.4)):
        assemble(large)


@pytest.mark.parametrize("route", ROUTES)
def test_joined_stream_is_the_whole_answer(route):
    answer, texts, _ = assemble(route(["one ", "two ", "three"]))
    if route in (_chat, _anthropic, _responses):
        assert "one two three" in texts
    assert "one two three" in str(answer)
    assert all(isinstance(t, str) for t in texts)


@pytest.mark.parametrize("value", [{"x": "y"}, ["y"], 3])
def test_stream_field_that_changes_type_is_still_refused(value):
    chunks = _chat(["a", "b", "c"])
    chunks[2]["choices"][0]["delta"]["content"] = value
    with pytest.raises(_Bad, match="changes type"):
        assemble(chunks)
