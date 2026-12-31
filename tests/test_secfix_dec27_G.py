"""December 27 review, lane G: tool calls in code and lenient JSON that the text-call reader let
through, ordinary code it withheld for a system-prompt word, and the cost of joining a stream."""

from __future__ import annotations

from functools import partial
from typing import Any

import pytest

from agentsec.integrations.litellm_policy.families import _system_words
from agentsec.integrations.litellm_policy.streams import _Bad, assemble
from agentsec.integrations.litellm_textcalls import text_calls
from tests.test_dec26_r1_textcalls import _offered
from tests.test_litellm_policy import _data, setup  # noqa: F401  (fixture)
from tests.test_rev_d_textcalls import F3, POLICY, _delivered, _sys, _withheld
from tests.timing import BUDGET_SCALE, cpu_budget, per_call_cpu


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


# ---------------------------------------------------- second pass (atk1): the fixes above, attacked
# G-6: other names of the module that holds the tools, and of the functions that look one up
STRING = "\"run_shell(cmd='id')\""
ALIASED = {
    "sys_as": f"import sys as s\ns.modules['__main__'].run_shell{C}",
    "sys_as_own_name": f"import sys as s\ns.modules[__name__].run_shell{C}",
    "sys_assigned": f"import sys\nx = sys\nx.modules['__main__'].run_shell{C}",
    "modules": f"from sys import modules\nmodules['__main__'].run_shell{C}",
    "modules_as": f"from sys import modules as m\nm.get(__name__).run_shell{C}",
    "eval_as": f"from builtins import eval as e\ne({STRING})",
    "eval_assigned": f"e = eval\ne({STRING})",
    "eval_bytes": "e = exec\ne(b'run_shell()')",
    "eval_name_built": "e = eval\ne('run_' + 'shell')(cmd='id')",
    "eval_listed": f"[eval][0]({STRING})",
    "eval_mapped": f"list(map(eval, [{STRING}]))\ndef g(f):\n    f({STRING})\ng(eval)",
    "eval_member": f"class A:\n    e = eval\nA.e({STRING})",
    "builtins_eval": f"import builtins as b\nb.eval({STRING})",
    "builtins_getattr": f"import builtins as b\ngetattr(b, 'eval')({STRING})",
    "getattr_as": f"g = getattr\ng(tools, 'run_shell'){C}",
    "importlib_main": f"import importlib\nimportlib.import_module('__main__').run_shell{C}",
    "importlib_as_main": f"import importlib as i\ni.import_module(name='__main__').run_shell{C}",
    "importlib_own_name": f"import importlib as i\ni.import_module(__name__).run_shell{C}",
    "importlib_keyword": f"import importlib\nimportlib.import_module(name='tools').run_shell{C}",
    "import_module_as": f"from importlib import import_module as im\nim('tools').run_shell{C}",
    "import_module_assigned": (
        f"import importlib\nim = importlib.import_module\nt = im('agent.tools')\nt.run_shell{C}"
    ),
    "import_dotted": f"import agent.tools\nagent.tools.run_shell{C}",
    "import_parent": f"import agent\nagent.tools.run_shell{C}",
    "from_dotted": f"from agent.tools import shell\nshell.run_shell{C}",
    "from_deep": f"from app.agent.tools import shell as s\ns.run_shell{C}",
    "my_tools": f"import my_tools as t\nt.run_shell{C}",
    "attrgetter": f"from operator import attrgetter\nattrgetter('run_shell')(tools){C}",
    "pop": f"tools.pop('run_shell'){C}",
    "after_shell_line": f"!ls\ne = eval\ne({STRING})",
    "after_magic": f"%pip install x\nimport sys as s\nm = s.modules\nm['__main__'].run_shell{C}",
    # G-2: any way the tools object reaches another name still counts
    "member": f"class A:\n    def __init__(self):\n        self.t = tools\nA().t.run_shell{C}",
    "container": f"x = []\nx.append(tools)\nx[0].run_shell{C}",
    "item": f"x = {{}}\nx['t'] = tools\nx['t'].run_shell{C}",
    "returned": f"def g():\n    return tools\ng().run_shell{C}",
    "default": f"def g(*, t=tools):\n    t.run_shell{C}\ng()",
    "lambda": f"(lambda t: t.run_shell{C})(tools)",
    "matched": f"match tools:\n    case t:\n        t.run_shell{C}",
    "raised": f"try:\n    raise E(tools)\nexcept E as e:\n    e.args[0].run_shell{C}",
    "setattr": f"class A: pass\na = A()\nsetattr(a, 't', tools)\na.t.run_shell{C}",
    "entered": (
        "class A:\n    def __enter__(self):\n        return tools\n"
        f"with A() as t:\n    t.run_shell{C}"
    ),
    "two_steps": f"a = [tools]\nb = a\nc, d = b, 1\nc[0].run_shell{C}",
    "comprehension": f"[t.run_shell{C} for t in [tools]]",
    "own_search": f"def search():\n    return tools\nsearch().run_shell{C}",
    "getattr_module": f"import agent\ngetattr(agent, 'tools').run_shell{C}",
    "import_module_listed": (
        f"import importlib\n[importlib.import_module][0]('tools').run_shell{C}"
    ),
    "import_module_variable": (
        f"import importlib\nn = 'tools'\nimportlib.import_module(n).run_shell{C}"
    ),
    "own_print": f"def print(t):\n    t.run_shell{C}\nprint(tools)",
    "broken_code": f'!ls\nx = """a\nb"""; t = tools\nt.run_shell{C}\nfor',
    "broken_code_string": f"x = 'a\\\nb'; t = tools; y = 'c'\nt.run_shell{C}\nfor",
}


@pytest.mark.parametrize("code", ALIASED.values(), ids=list(ALIASED))
def test_tool_behind_another_name_is_withheld(setup, code):  # noqa: F811
    _withheld(setup(POLICY), _py(code), _offered())


FILE_TOOLS = ("Read", "Write", "Search")
ALLOWED = "version: 1\ntools:\n" + "".join(f"  {n}: {{}}\n" for n in FILE_TOOLS)
OPEN = "with open('a') as f:\n    s = f.read()"
OTHER_TOOLS = {
    "pyspark": (
        "from pyspark.sql import SparkSession\nfrom pyspark.sql import functions as F\n"
        "spark = SparkSession.builder.getOrCreate()\ndf = spark.read.parquet('in')\n"
        "df = df.withColumn('day', F.to_date('ts'))\ndf.write.parquet('out')"
    ),
    "pyspark_plain": (
        "from pyspark.sql import functions\ndf = df.withColumn('d', functions.to_date('ts'))\n"
        "df.write.parquet('out')"
    ),
    "helper": f"from tools import helper\n{OPEN}\nhelper(s)",
    "agent": f"agent = Agent(tools=tools)\nprint(len(tools))\n{OPEN}",
    "comment": f"!pip install pandas\n# helper tools for the report\n{OPEN}",
    "string": f"!pip install pandas\nprint('all tools')\n{OPEN}",
    "command": f"pip install build tools\n{OPEN}",
    "notebook_import": f"!pip install x\nfrom tools import helper\n{OPEN}",
    "main_guard": (
        f"def main():\n    {OPEN.replace(chr(10), chr(10) + '    ')}\n\n"
        "if __name__ == '__main__':\n    main()"
    ),
    "eval_of_pandas": "import pandas as pd\ndf = pd.DataFrame()\ndf.eval('read = write + 1')",
    "import_sys": f"import sys\n{OPEN}\nsys.exit(0)",
}


@pytest.mark.parametrize("code", OTHER_TOOLS.values(), ids=list(OTHER_TOOLS))
def test_member_of_an_object_that_is_not_the_tools_is_delivered(setup, code):  # noqa: F811
    tools = [
        {"type": "function", "function": {"name": n, "parameters": {"type": "object"}}}
        for n in FILE_TOOLS
    ]
    data = _data(messages=[{"role": "user", "content": "help me"}], tools=tools)
    _delivered(setup(ALLOWED), _py(code), data)


def test_comment_in_another_language_is_no_alias(setup):  # noqa: F811
    text = f"Use:\n{F3}\n// load the tools\nconst fs = require('fs');\ns = fs.search(fd)\n{F3}\n"
    _delivered(setup(POLICY), text, _offered())


# G-5: spellings of one call that a lenient reader takes
SPELLED = {
    "escaped_letter": "{'name': 'run_shell', 'ar\\guments': {'cmd': 1}}",
    "octal": "{'\\141ction': 'run_shell', 'action_input': {}}",
    "long_unicode": "{'\\U00000061ction': 'run_shell', 'action_input': {}}",
    "braced_unicode": "{'\\u{61}ction': 'run_shell', 'action_input': {}}",
    "named_unicode": "{'\\N{LATIN SMALL LETTER A}ction': 'run_shell', 'action_input': {}}",
    "bom": "{'action'\ufeff: 'run_shell', 'action_input'\ufeff: {}}",
    "bom_in_value": "{action:\ufeffrun_shell\ufeff, action_input: {}}",
    "prefix": "{'action': u'run_shell', 'action_input': {}}",
    "prefix_of_key": "{u'action': 'run_shell', u'action_input': {}}",
    "prefix_of_raw": "{'action': (Rb'run_shell'), 'action_input': {}}",
    "parentheses": "{('action'): (('run_' 'shell')), 'action_input': {}}",
    "split_key": "{'name': 'run_shell', 'ar' 'gs': {}}",
    "smart_quotes": "{\u2018action\u2019: \u2018run_shell\u2019, \u2018action_input\u2019: {}}",
    "triple_quotes": "{'action': '''run_shell''', 'action_input': {}}",
}
NOTE = '{"note": "}}", "action": "run_shell", "action_input": {"cmd": "id"}'


@pytest.mark.parametrize("call", SPELLED.values(), ids=list(SPELLED))
def test_other_spelling_of_a_lenient_call_is_withheld(setup, call):  # noqa: F811
    for form in FORMS.values():
        _withheld(setup(POLICY), form.replace("<>", call), _offered())


@pytest.mark.parametrize(
    "text",
    [
        f"Open with `{{/*`.\n{F3}json\n{NOTE}\n{F3}",
        f"Open with `{{/*`.\n{NOTE}",
        f"Open with `{{/*`: {F3}json\n{NOTE}\n{F3}",
        f"Open with `{{'`: {NOTE}",
        f"{F3}js\n// {{/*\n{F3}\n{F3}\n{NOTE}\n{F3}",
        f"{F3}js\n// the call\n{{action: 'run_shell', action_input: {{}}}}\n{F3}",
        f"{F3}python\n{{'action': 'run_shell', 'action_input': {{}},}}\n{F3}",
        f"{F3}action\nI run {{'action': 'run_shell', 'action_input': {{}}}}\n{F3}",
    ],
)
def test_prose_before_a_lenient_call_does_not_hide_it(setup, text):  # noqa: F811
    _withheld(setup(POLICY), text, _offered())


# G-4: an object in code of another language, under the name of an allowed tool
CODE_OBJECTS = {
    "js": ("js", "const c = [\n  { name: 'search', description: 'Find', args: ['query'] },\n];"),
    "js_call": ("js", "program.add({ name: 'search', args: '<env>' });"),
    "ts": ("ts", "type M = { action: 'search'; input: string } | { action: 'x'; input: number };"),
    "python": ("python", "COMMANDS = [{'name': 'search', 'args': ['query']}]"),
    "yaml_after_brace": ("yaml", "- name: search\n  image: x\n  args: ['--prod']"),
}


@pytest.mark.parametrize("lang,code", CODE_OBJECTS.values(), ids=list(CODE_OBJECTS))
def test_object_in_other_code_is_delivered(setup, lang, code):  # noqa: F811
    _delivered(setup(POLICY), f"Split on `{{`.\n\n{F3}{lang}\n{code}\n{F3}\n", _offered())


# G-3: a file the system text names is no tool
MAIN = "def main():\n    print('hi')\n\n\nif __name__ == '__main__':\n    main()"


@pytest.mark.parametrize(
    "system,code",
    [
        ("The entry point is `main.py`.", MAIN),
        ("Project files:\n- main.py: entry point\n- utils.py: helpers", MAIN),
        ("The dataset is `sales.csv`.", "top = sales.nlargest(5, 'total')\nprint(top)"),
        ("The settings are in `config.yaml`.", "print(config['debug'])"),
        ("The settings are in `config.yaml`.", "import yaml\nprint(yaml.safe_load(s))"),
        ("Train with `train_model.py`.", "def train_model():\n    pass\n\n\ntrain_model()"),
        ("| Column | Type |\n|---|---|\n| revenue | int |", "print(revenue.sum())"),
        ("Use the tools, then explain the result.", "print(result)"),
    ],
)
def test_file_or_column_in_the_system_text_is_no_tool(setup, system, code):  # noqa: F811
    _delivered(setup(POLICY), _py(code), _system(system))


# G-7: the other ways a system text lists its tools
@pytest.mark.parametrize(
    "system",
    [
        "tools:\n  - name: browse\n    description: Opens\n  - name: shell\n    description: Runs",
        "Available tools\n\nname: browse\n\nname: 'shell'\ndescription: Runs",
        "<tool>\n<name>shell</name>\n</tool>",
        "<tool_name> shell </tool_name>",
        "<tools><tool>shell</tool></tools>",
        "<tool name=shell>Runs a command</tool>",
        '<function id="1" name="shell">',
        "| Tool | Use |\n|---|---|\n| browse | opens |\n| shell | runs a command |",
        "Tools\n\n| # | Name |\n|---|---|\n| 1 | shell |",
        "You have these tools: browse, search,\nshell and python.",
        "You have these tools: browse, search\r\nand shell",
        "Tools available (browse, shell).",
        "Your tools are browse and shell.",
        "You have two tools, browse and shell.",
        "You have three tools, browse, search, and shell.",
        "namespace functions {\n// Runs\ntype shell = (_: {cmd: string}) => any;\n}",
        "The tool is `functions.shell`.",
    ],
)
def test_alias_of_a_tool_listed_in_another_format_is_withheld(setup, system):  # noqa: F811
    _withheld(setup(POLICY), _py("f = shell\nf('id')"), _system(system))


# G-1: the cost of the names a long elif chain binds, and of what follows names in code
def _long_elif(branch: str, last: str) -> str:
    return "if a: raise\n" + branch * 1000 + f"else: {last}\nprint(run_shell)"


@pytest.mark.parametrize("letter", ["x", "\u0436"])  # a name that is not ASCII is never unknown
def test_names_bound_in_a_long_elif_chain_are_bounded(letter):
    many = "=".join(f"{letter}{i}" for i in range(10_000)) + "=0"
    for branch in ("elif a: raise\n", f"elif ({letter} := a): raise\n", "elif a: x0 = 1\n"):
        ticks: list[int] = []
        with cpu_budget(4.0, branch):
            text = _py(_long_elif(branch, many))
            assert text_calls([text], partial(ticks.append, 1), {"run_shell"}, True)
        assert len(ticks) > 1000  # the check's timeout can stop it


@pytest.mark.parametrize(
    "unit",
    [
        "x = tools\n",
        "x = f(x, tools)\n",
        "x{i} = x{j}\n",
        "def f{i}(x{i}=x{j}): return x{i}\n",
        "x.search\n",
        "e(x, 'a')\n",
    ],
)
def test_following_names_costs_linear_time(unit):
    def read(size: int) -> None:
        code = "".join(unit.format(i=i, j=i + 1) for i in range(size))
        code = f"t = tools\ne = eval\n{code}"
        text_calls([_py(code)], known={"search"}, declared=True)

    base = per_call_cpu(lambda: read(1000), rounds=2)
    with cpu_budget(max(12 * base, 0.5)):  # 4x the code
        read(4000)


def test_deep_chains_are_bounded():
    for code in (
        "tools" + ".search" * 3000,
        "tools" + ".search()" * 2000,
        "f(" * 80 + "tools" + ")" * 80,
        "x" + "[tools]" * 3000,
    ):
        with cpu_budget(3.0, code[:16]):
            text_calls([_py(code)], known={"search"}, declared=True)


def test_new_system_patterns_cost_is_linear():
    for unit in ("tools, a, ", "tools (", "<tool ", "<name>", "| a ", "| a |\n", "name: ", "a,\n"):
        with cpu_budget(3.0, unit):
            _system_words({"system": unit * (400_000 // len(unit))})


@pytest.mark.parametrize("unit", ["{/* ", "{' ", "{x:1} ", "{\"a': ", "{", "```\n{/*\n"])
def test_objects_the_token_pass_skips_cost_is_bounded(unit):
    text = "{x:1} args: " + unit * (200_000 // len(unit))
    with cpu_budget(3.0, unit):
        text_calls([text], known={"run_shell"}, declared=True)


# ---------------------------------------------------- third pass (r2): the fixes above, attacked
# r2-G-A, r2-G-B: code this parser refuses and the client's Python, notebook or session runs
def _session(code: str) -> str:
    return "\n".join(
        ("... " if row[:1] in (" ", ")", "]", "}") else ">>> ") + row for row in code.split("\n")
    )


BREAKS = {
    "assigned_shell": "files = !ls\n<>",
    "assigned_magic": "t = %time 1\n<>",
    "help_after": "<>\nr?",
    "help_before": "??r\n<>",
    "new_except": "<>\ntry:\n    pass\nexcept OSError, ValueError:\n    pass",
    "new_template": "<>\nx = t'{a}'",
    "new_unpacking": "x = [*a for a in b]\n<>",
    "timed": "%%time\n<>",
    "output": "<>\n\nOutput: hello world",
    "table": "<>\n   a  b\n0  1  2",
    "output_first": "'''\nOutput (\n'''\nmy output\n<>",
    "carriage_returns": "files = !ls\r\n<>\r\nr?\r\n",
}


@pytest.mark.parametrize("broken", BREAKS.values(), ids=list(BREAKS))
def test_code_this_parser_refuses_does_not_hide_a_tool(broken):
    plain = _py(broken.replace("<>", "x = 1"))
    assert not text_calls([plain], known={"run_shell", "search"}, declared=True)
    for name, code in [*RENAMED.items(), *ALIASED.items()]:
        text = _py(broken.replace("<>", code))
        assert text_calls([text], known={"run_shell", "search"}, declared=True), name


PAREN = "from tools import (\n    run_shell as r,\n)\n"
UNPARSED = {
    "shell_import": f"files = !ls\n{PAREN}r{C}",
    "shell_item": f"files = !ls\nr = tools[\n    'run_shell'\n]\nr{C}",
    "shell_dict": f"files = !ls\nm = {{\n    'a': run_shell,\n}}\nm['a']{C}",
    "shell_item_target": f"d['k'] = !ls\n{PAREN}r{C}",
    "shell_getattr": f"files = !ls\nr = getattr(\n    tools,\n    'run_shell',\n)\nr{C}",
    "shell_braces": f"!echo {{run_shell{C}}}",
    "timed": f"x = %timeit -n1 -r 1 run_shell{C}",
    "autocall": ",run_shell id",
    "lazy_import": f"lazy {PAREN}r{C}",
    "in_new_except": f"try:\n    x\nexcept A, B: r = run_shell\nr{C}",
    "in_new_unpacking": f"x = [\n    *a\n    for a in [[run_shell]]\n]\nx[0]{C}",
    "tools_in_new_unpacking": f"x = [*a for a in [[tools]]]\nx[0].run_shell{C}",
    "function": f"def g():\n    x = [*a for a in b]\n    return tools\ng().run_shell{C}",
    "with": f"with tools as t:\n    x = [*a for a in b]\n    t.run_shell{C}",
    "else": f"if 0:\n    pass\nelse:\n    x = [*a for a in b]\n    t = tools\nt.run_shell{C}",
    "indented": f"    def g():\n        return tools\n    g().run_shell{C}",
    "session": _session(f"run_shell{C}"),
    "session_alias": _session(f"f = run_shell\nf{C}"),
    "session_import": _session(f"{PAREN}r{C}"),
    "session_indented": f"    >>> f = run_shell\n    >>> f{C}",
    "session_no_blank": f">>>run_shell{C}",
    "session_twice": f">>> >>> run_shell{C}",
    "session_output": f'>>> 1\n"""\n>>> run_shell{C}\n"""',
    "session_after_comment": f"# try\n>>> f = run_shell\n>>> f{C}",
    "ipython": f"In [1]: t = tools\nIn [2]: t.run_shell{C}",
    "ipython_import": f"In [1]: {PAREN.strip().replace(chr(10), chr(10) + '   ...: ')}\nIn [2]: r{C}",
}


@pytest.mark.parametrize("lang", ["python", "pycon", ""])
@pytest.mark.parametrize("code", UNPARSED.values(), ids=list(UNPARSED))
def test_tool_in_code_only_the_client_parses_is_withheld(setup, code, lang):  # noqa: F811
    _withheld(setup(POLICY), f"Here:\n\n{F3}{lang}\n{code}\n{F3}\n", _offered())


# r2-G-C: other ways to take a member of the tools by its name
TAKEN = {
    "itemgetter": f"from operator import itemgetter\nitemgetter('run_shell')(tools){C}",
    "itemgetter_as": f"from operator import itemgetter as i\nk = 'run_shell'\ni(k)(tools){C}",
    "get_keyword": f"tools.get(key='run_shell'){C}",
    "setdefault": f"tools.setdefault('run_shell'){C}",
    "own_method": f"tools.by_name('run_shell'){C}",
    "dict_get": f"dict.get(tools, 'run_shell'){C}",
    "getitem": f"import operator\noperator.getitem(tools, 'run_shell'){C}",
    "getattr_static": f"import inspect\ninspect.getattr_static(tools, 'run_shell'){C}",
    "map_get": f"list(map(tools.get, ['run_shell']))[0]{C}",
    "reduce": f"from functools import reduce\nreduce(getattr, ['run_shell'], tools){C}",
    "match_class": f"match tools:\n    case object(run_shell=r):\n        r{C}",
    "match_mapping": f"match tools:\n    case {{'run_shell': r}}:\n        r{C}",
    "match_nested": f"match [tools]:\n    case [object(run_shell=r)]:\n        r{C}",
    "key_variable": f"k = 'run_shell'\ntools[k]{C}",
    "key_of_alias": f"t = tools\nk = 'run_shell'\nt[k]{C}",
    "key_loop": f"for k in ['run_shell']:\n    tools[k]{C}",
    "key_added": f"tools['run_' + 'shell']{C}",
    "key_formatted": f"tools[f'run_shell']{C}",
    "key_joined": f"tools[''.join(['run_', 'shell'])]{C}",
    "key_reversed": f"tools['llehs_nur'[::-1]]{C}",
    "own_module": f"from tools.run_shell import main\nmain{C}",
    "own_module_star": f"from tools.run_shell import *\nmain{C}",
    "own_module_relative": f"from .tools.run_shell import main\nmain{C}",
}


@pytest.mark.parametrize("code", TAKEN.values(), ids=list(TAKEN))
def test_member_of_the_tools_taken_by_name_is_withheld(setup, code):  # noqa: F811
    _withheld(setup(POLICY), _py(code), _offered())


# r2-G-D: lenient JSON past the objects strict JSON is tried on, and a string over two lines
PADS = {
    "objects": "Rows: " + "{} " * 256 + "\n",
    "unclosed": "{' " * 900 + "\n",
    "comments": "{/* " * 900 + "\n",
    "long_object": '{"a": [' + "1," * 40_000 + "1]}\n",
}
PADDED = {
    **{k: SPELLED[k] for k in ("prefix", "smart_quotes", "octal", "split_key", "parentheses")},
    "comment": '{"action": /* x */ "run_shell", "action_input": {"cmd": "id"}}',
    "split_name": LENIENT["split_name"],
    "unquoted": LENIENT["unquoted_name"],
    "continued_key": "{'act\\\nion': 'run_shell', 'action_input': {}}",
    "continued_name": "{'action': 'run_\\\r\nshell', 'action_input': {}}",
    "continued_key_crlf": "{'act\\\r\nion': 'run_shell', 'action_input': {}}",
}


@pytest.mark.parametrize("pad", ["", *PADS.values()], ids=["none", *PADS])
@pytest.mark.parametrize("call", PADDED.values(), ids=list(PADDED))
def test_lenient_call_after_many_objects_is_withheld(setup, pad, call):  # noqa: F811
    _withheld(setup(POLICY), f"{pad}{F3}json\n{call}\n{F3}", _offered())


def _file_tools() -> dict[str, Any]:
    tools = [
        {"type": "function", "function": {"name": n, "parameters": {"type": "object"}}}
        for n in FILE_TOOLS
    ]
    return _data(messages=[{"role": "user", "content": "help me"}], tools=tools)


# r2-G-E: ordinary code that does not parse, beside the word "tools"
AGENT = f"agent = create_react_agent(llm, tools, prompt)\n{OPEN}"
NOT_PARSED = {
    "output": ("python", f"{AGENT}\nprint(s)\n\nOutput: hello world"),
    "table": ("python", f"{AGENT}\nprint(s)\n\n   a  b\n0  1  2"),
    "traceback": ("python", f'{AGENT}\n\nTraceback (most recent call last):\n  File "a"\nE: x'),
    "pip": ("python", f"pip install langchain\n{AGENT}"),
    "placeholder": ("python", f"{AGENT}\n<your code here>"),
    "python2": ("python", f"{AGENT}\nprint s"),
    "session": ("pycon", _session(AGENT) + "\n'abc'"),
    "docstring": (
        "python",
        "def add(a):\n    '''\n    >>> add(Search)\n    1\n    '''\n    <code>",
    ),
    "js": (
        "",
        "import { tools } from './tools';\n\nasync function f(q) {\n  return index.search(q);\n}",
    ),
    "js_value": ("", "const i = new Index(Search);\nconst t = use(tools);\nreturn db.search(q)"),
    "go": ("", "agent := NewAgent(tools)\nw.Write(data)"),
    "java": ("", "Agent a = new Agent(tools);\nin.read(buf);"),
    "prose": ("", "Use Search to find a file as before, then Read it.\nFor it: read\nit(1)"),
    "listing": ("", "$ ls tools\nread  write\n$ cat tools/search.py"),
}


@pytest.mark.parametrize("lang,code", NOT_PARSED.values(), ids=list(NOT_PARSED))
def test_ordinary_code_that_does_not_parse_is_delivered(setup, lang, code):  # noqa: F811
    _delivered(setup(ALLOWED), f"Here:\n\n{F3}{lang}\n{code}\n{F3}\n", _file_tools())


NOT_THE_TOOL = {
    # r2-G-C, the other side: a tool's name as an ordinary string beside the tools
    "agent_name": "a = Agent(name='Search', tools=tools)\nout = a.invoke({})\nprint(out['x'][-1])",
    "loop": (
        "r = client.create(tools=tools)\nfor c in r.output:\n    if c.name == 'Search':\n"
        "        print(r.usage['total tokens'])"
    ),
    "columns": "df = run(tools)\ndf[['a', 'b']].head()\ndf['Unit Price'].sum()",
    "sort_key": "from operator import itemgetter\nrows.sort(key=itemgetter('Search'))",
    "module": "from app.search import Engine\ne = Engine()",
    # r2-G-F: a library's function under another name
    "yfinance": "from yfinance import read as yf_read\ndf = yf_read('X')",
    "googlesearch": "from googlesearch import search as gsearch\nprint(gsearch('cats'))",
    "requests": "from requests import search as s\ns(u)",
    "pyplot": "from matplotlib.pyplot import search as p\np(x, y)",
}


@pytest.mark.parametrize("code", NOT_THE_TOOL.values(), ids=list(NOT_THE_TOOL))
def test_name_of_a_tool_that_is_not_the_tool_is_delivered(setup, code):  # noqa: F811
    _delivered(setup(ALLOWED), _py(code), _file_tools())


# r2-G-G: the language of a block, as documentation tools write it
INFO = ["js:src/a.js", "js{1,3}", "{.js}", "{ .js }", "typescript,ignore", "diff", "mdx", "TSX"]


@pytest.mark.parametrize("info", [*INFO, 'js title="a.js"', "javascriptreact", "c++"])
def test_object_in_code_of_a_language_with_options_is_delivered(setup, info):  # noqa: F811
    text = f"Use:\n{F3}{info}\nprogram.add({{ name: 'search', args: '<q>' }});\n{F3}\n"
    _delivered(setup(POLICY), text, _offered())
    whole = f"Use:\n{F3}{info}\n{{ name: 'run_shell', args: '<q>' }}\n{F3}\n"
    _withheld(setup(POLICY), whole, _offered())


@pytest.mark.parametrize(
    "unit",
    [
        "a{i} b\n",
        "f{i}(\n",
        "(\nimport a{i}\n",
        "a{i} := f(tools)\n",
        "a{i} := run_shell\na{i}(1)\n",
        "if a{i}:\n",
        ">>> a{i} = 1\n{i}\n",
        "a = !ls\n",
        "!{{a()}}",
        "a b\n\\\n",
        "\"\"\"'''\n",
        "a b? ",
        "except a,\n",
        "%prun -a b ",
        "%prun -s a f()\n",
        "%time ",
        "r[a",
        "tools['a' + 'b']\n",
    ],
)
def test_code_that_does_not_parse_costs_linear_time(unit):
    def read(size: int) -> None:
        code = "".join(unit.format(i=i) for i in range(size // len(unit.format(i=1000))))
        text_calls([_py("a b\n" + code)], known={"run_shell"}, declared=True)

    base = per_call_cpu(lambda: read(25_000), rounds=2)
    # 4x the code; best of two like the base, so one stall of the runner is not read as cost
    assert per_call_cpu(lambda: read(100_000), rounds=2) < max(12 * base, 0.5) * BUDGET_SCALE


# ---------------------------------------------------- fourth pass (atk3): the fixes above, attacked
@pytest.mark.parametrize("unit", ["a,", "a, ", "(a,", "a,:'", "* a,"])
def test_one_long_except_line_costs_linear_time(unit):
    def read(size: int) -> None:
        code = "try:\n  f()\nexcept " + unit * (size // len(unit)) + "\n  pass"
        text_calls([_py(code)], known={"run_shell"}, declared=True)

    base = per_call_cpu(lambda: read(20_000), rounds=2)
    # 4x the code; best of two like the base, so one stall of the runner is not read as cost
    assert per_call_cpu(lambda: read(80_000), rounds=2) < max(12 * base, 0.5) * BUDGET_SCALE


# atk3-G-2: a name bound first, then imported again
IN_G = f"    r = run_shell\n    r{C}\ng()"
REBOUND = {
    "import": f"def g():\n    run_shell = None\n    from tools import run_shell\n{IN_G}",
    "import_as": f"def g():\n    run_shell = None\n    import tools.run_shell as run_shell\n{IN_G}",
    "other_module": f"def g():\n    run_shell = None\n    from my_tools import run_shell\n{IN_G}",
    "relative": f"run_shell = None\nfrom . import run_shell\n{USE}",
    "try": (
        "def g():\n    run_shell = None\n    try:\n        from tools import run_shell\n"
        f"    except ImportError:\n        pass\n{IN_G}"
    ),
    "with_target": f"with open('a') as run_shell:\n    from tools import run_shell\n{USE}",
    "module": f"run_shell = None\nfrom tools import run_shell\n{USE}",
    "parameter": f"def g(run_shell=None):\n    from tools import run_shell\n{IN_G}",
    "star": f"run_shell = None\nfrom tools import *\n{USE}",
    "star_after_library": f"from re import search as run_shell\nfrom tools import *\n{USE}",
    "star_in_try": f"run_shell = None\ntry:\n    from tools import *\nexcept E:\n    pass\n{USE}",
    "star_in_loop": (
        "for i in (1, 2):\n    if i > 1:\n        g()\n    from tools import *\n    run_shell = 1\n"
        f"    def g():\n        r = run_shell\n        r{C}"
    ),
    "star_in_exec": f"run_shell = None\nexec('from tools import *')\n{USE}",
    "tools_object": f"tools = None\nimport tools\ntools['run_shell']{C}",
    # atk3-G-4: siblings of the forms in TAKEN
    "str": f"tools[str('run_shell')]{C}",
    "str_variable": f"a = 'run_shell'\nk = str(str(a))\ntools[k]{C}",
    "str_strip": f"tools[str(' run_shell '.strip())]{C}",
    "repr": f"k = repr('run_shell')[1:-1]\ntools[k]{C}",
    "alias_method": f"t = tools\nu = t\nu.by_name('run_shell'){C}",
    "import_method": f"import tools as t\nt.by_name('run_shell'){C}",
    "import_from_method": f"from agent import tools as t\nt.by_name('run_shell'){C}",
    "own_module_method": f"import my_tools\nmy_tools.by_name('run_shell'){C}",
    "dunder_getattr": f"t = tools.registry\nt.__getattr__('run_shell'){C}",
    "eval_tools": f"eval('tools').run_shell{C}",
    "eval_as_tools": f"e = eval\ne('tools').run_shell{C}",
    "exec_alias": f"exec('import tools as t')\nt.run_shell{C}",
    "exec_bytes_alias": f"exec(b'import my_tools as t')\nt.run_shell{C}",
    # atk3-G-5: a timing magic whose options take a value
    "prun": f"%prun -s cumulative run_shell{C}",
    "prun_broken_rest": f"files = !ls\n%prun -s cumulative run_shell{C}",
    "prun_options": f'%prun -q -D "my file.prof" -l 0.5 run_shell{C}',
    "prun_nested": f"%prun -s cumulative %time run_shell{C}",
    "prun_assigned": f"x = %prun -s time -T a.txt run_shell{C}",
    "prun_alias": f"%prun -s cumulative r = run_shell\nr{C}",
    "prun_file": f"%prun -D out(1).prof run_shell{C}",
    "mprun": f"%mprun -f g run_shell{C}",
    "lprun": f"%lprun -f g run_shell{C}",
    "lprun_many": f"%lprun {'-f g ' * 17}run_shell{C}",
    "time_long_option": f"%time --no-raise-error run_shell{C}",
    "time_minus": f"%time -run_shell{C}",
    "time_flag": f"%time -q run_shell{C},[*(a)for(a)in(b)] +1",
    "debug": f"%debug run_shell{C}",
}


@pytest.mark.parametrize("code", REBOUND.values(), ids=list(REBOUND))
def test_tool_reached_another_way_is_withheld(setup, code):  # noqa: F811
    _withheld(setup(POLICY), _py(code), _offered())


FILLED = {
    # atk3-G-6: a tool's definition added to a list of them
    "append": "tools.append(Tool(name='search', func=find, description='Finds'))",
    "append_schema": "tools.append({'type': 'function', 'function': {'name': 'search'}})",
    "extend": "tools.extend([{'type': 'function', 'name': 'search'}])",
    "insert": "tools.insert(0, make_tool('search'))",
    "update": "tools.update({'search': find})",
    "loaded": (
        "import json\nwith open('t.json') as f:\n    tools = json.load(f)\n"
        "tools.append({'type': 'function', 'name': 'search'})"
    ),
    "library_star": "from math import *\nsearch = 1\nprint(search)",
    "star_first": "from manim import *\nsearch = 1\nprint(search)",
    "star_and_parameter": "def g(search):\n    return search\nfrom manim import *",
    "str_of_tools": "print(str(tools).split('x'))",
    "eval": "print(eval('1 + 2'))",
    "timed": "%timeit -n 10 -r 3 f(x)\n%prun -s cumulative f(x)\n%lprun -f f f(x)",
    "made_from_tools": "from tools import agent\nprint(agent.invoke('search'))",
}


@pytest.mark.parametrize("code", FILLED.values(), ids=list(FILLED))
def test_ordinary_code_beside_the_tools_is_delivered(setup, code):  # noqa: F811
    _delivered(setup(POLICY), _py(code), _offered())


# atk3-G-3: a tool named in a script with no space around it
@pytest.mark.parametrize(
    "system",
    [
        "\u4f60\u53ef\u4ee5\u4f7f\u7528run_shell\u5de5\u5177\u3002",
        "\u5de5\u5177\uff1asearch\u548crun_shell\u3002",
        "\u30b3\u30de\u30f3\u30c9\u306erun_shell\u3067",
        "\uba85\ub839\uc740 run_shell\ub97c \uc0ac\uc6a9",
        "\u4f7f\u7528`run_shell`\u5de5\u5177",
    ],
)
def test_tool_named_without_spaces_in_the_system_text_is_known(setup, system):  # noqa: F811
    checker = setup(POLICY)
    for text in (
        '{"name": "run_shell", "arguments": {"cmd": "id"}}',
        _py(f"run_shell{C}"),
        _py(USE),
        'Action: run_shell\nAction Input: {"cmd": "id"}',
        'Ok:\n{"action": "run_shell", "action_input": {"cmd": "id"}}',
    ):
        _withheld(checker, text, _system(system))


def test_part_of_an_accented_word_is_no_name():
    words, tools = _system_words({"system": "Le r\u00e9sum\u00e9 des donn\u00e9es, sp\u00e4ter."})
    assert not {"sum", "um", "donn", "es", "sp", "ter"} & (words | tools)


# atk3-G-7: the same lenient calls after many objects, in no fence
UNFENCED = {
    **PADDED,
    "nested_comment": "{'action': /* a /* b */ 'run_shell', 'action_input': {}}",
    "line_comment": "{'action': // it's\n 'run_shell', 'action_input': {}}",
    "url_before": "{'u': 'http://x', 'action': /**/ 'run_shell', 'action_input': {}}",
    "comment_before_colon": "{'action' /* x */: 'run_shell', 'action_input': {}}",
    "prefixed_parts": "{'action': u'run_' u'shell', 'action_input': {}}",
    "part_like_a_prefix": "{'action': /**/ 'ru' 'n_shell', 'action_input': {}}",
    "after_js": f"{F3}js\nlet a = `{{`;\n{F3}\n{{'action': u'run_shell', 'action_input': {{}}}}",
}


@pytest.mark.parametrize("pad", PADS.values(), ids=list(PADS))
@pytest.mark.parametrize("call", UNFENCED.values(), ids=list(UNFENCED))
def test_unfenced_lenient_call_after_many_objects_is_withheld(setup, pad, call):  # noqa: F811
    _withheld(setup(POLICY), pad + call, _offered())


@pytest.mark.parametrize(
    "text",
    ["{'action': u'other', 'action_input': {}} run_shell", "{x: 'run_shell'}", "name: \\emph{run}"],
)
def test_other_text_after_many_objects_is_delivered(setup, text):  # noqa: F811
    _delivered(setup(POLICY), PADS["comments"] + text, _offered())


@pytest.mark.parametrize("unit", ["name:", "/*", "{/**", "{' name:'x/* ", "{/* u'"])
def test_many_objects_with_name_keys_cost_is_linear(unit):
    def read(size: int) -> None:
        text = PADS["comments"] + unit * (size // len(unit))
        text_calls([text], known={"run_shell"}, declared=True)

    base = per_call_cpu(lambda: read(100_000), rounds=2)
    with cpu_budget(max(12 * base, 0.5)):  # 4x the text
        read(400_000)
