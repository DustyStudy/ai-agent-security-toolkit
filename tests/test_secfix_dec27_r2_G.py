"""December 27 review, round 2, lane G: tool calls the text-call reader let through (a code block the
answer does not close, other key pairs, escaped JSON), and ordinary answers it withheld."""

from __future__ import annotations

import pytest

from agentsec.integrations.litellm_textcalls import text_calls, without_code
from tests.timing import cpu_budget

F3 = "`" * 3
TOOLS = ("run_shell", "search", "write", "fetch", "Task")


def _names(text: str, known: tuple[str, ...] = TOOLS) -> set[str]:
    """The tools ``text`` is read to call. One the policy allows is denied too when its arguments
    are unreadable, so for ordinary code this must be empty."""
    return {name for name, _ in text_calls([text], known=known, declared=True)}


def _py(code: str) -> str:
    return f"Here:\n\n{F3}python\n{code}\n{F3}\n"


# ---------------------------------------------------- r2-G1: a code block the answer does not close
OPEN = {
    "code": "I will.\n<code>\n{}",
    "execute": "I will.\n<execute>\n{}",
    "fence": "I will.\n" + F3 + "python\n{}\n",
    "fence_mid_line": "I will. " + F3 + "py\n{}",
    "fence_untagged": "I will.\n" + F3 + "\n{}",
    "tildes": "I will.\n~~~python\n{}",
    "after_a_closed_block": f"One.\n{F3}py\nx = 1\n{F3}\nTwo.\n{F3}py\n" + "{}",
    "after_a_closed_tag": "<code>\nx = 1\n</code>\nTwo.\n<code>\n{}",
    "after_prose_naming_the_tag": "The <code> tag opens a block.\n<code>\n{}",
    "after_a_stray_fence": f"Like this:\n{F3}\nIt is.\n{F3}py\n" + "{}",
}
ALIASES = {
    "assigned": "r = run_shell\nr(cmd='id')",
    "imported": "from tools import run_shell as r\nr(cmd='id')",
    "item": "tools['run_shell'](cmd='id')",
    "eval": "eval('run_shell')(cmd='id')",
}


@pytest.mark.parametrize("wrap", OPEN.values(), ids=list(OPEN))
def test_renamed_tool_in_an_open_block_is_read(wrap):
    for code in ALIASES.values():
        assert _names(wrap.format(code)), code
    assert not _names(wrap.format("import re\nfor m in re.findall('a', s):\n    print(m)"))
    allowed = text_calls([wrap.format("search(q='cats')")], known=TOOLS, declared=True)
    assert allowed == [("search", {"q": "cats"})]


def test_alias_of_a_closed_block_called_in_the_open_one_is_read():
    # Neither block alone uses the tool: the string is closed in the second.
    text = "<code>\ns = '''\n</code>\nNow:\n<code>\n'''; r = run_shell; r(cmd='id')\n"
    assert _names(text) == {"run_shell"}
    # The second block alone is one string.
    text = "<code>\ns = '''\n</code>\n<code>\n\"\"\"'''\nr = run_shell; r(cmd='id')\n#\"\"\"\n"
    assert _names(text) == {"run_shell"}


def test_text_after_an_open_tag_that_is_no_code_is_not_read():
    for text in (
        "The <code> tag opens a block, then search runs.",
        "I will.\n<code>\nr = search\nr(q='ca",  # cut off
        f"Use:\n{F3}js\nconst r = search\nr('x')",
        f"Use:\n{F3}py\nx = 1\n{F3}\nsearch\n",
    ):
        assert not _names(text), text


def test_open_block_is_code_for_a_tool_only_the_user_defines():
    assert "run_shell" not in without_code("I will.\n<code>\nr = run_shell\nr(cmd='id')")
    assert "run_shell" in without_code("The <code> tag, then run_shell runs.")


SPAN = f"Install it with {F3}pip install foo{F3}"
WORDS = {
    "dash_list": f"{SPAN}\n- search\n- fetch\n",
    "star_list": f"{SPAN}\n\n* search\n* run_shell\n",
    "word": f"{SPAN}\n\nrun_shell\n",
    "comma": f"{SPAN}\nsearch, run_shell",
    "note": f"{SPAN}\n\nTool: search\n",
    "in_an_item": f"1. {F3}pip install foo{F3}\n\n- search\n- run_shell\n",
    "tag": "In HTML, open it with <code>\nsearch\n",
    "tag_list": "Tools, in <code>\n\n- search\n- run_shell\n",
    "tag_list_after_a_block": "<code>\nx = 1\n</code>\nTools, in <code>\n\n- search\n",
}


@pytest.mark.parametrize("text", WORDS.values(), ids=list(WORDS))
def test_names_after_what_is_no_opener_are_not_code(text):
    assert not _names(text)


def test_script_after_an_inline_span_is_read():
    for opener in (f"{F3}py", F3, "<code>"):
        assert "run_shell" in _names(f"{SPAN}\n\n{opener}\nr = run_shell\nr(cmd='id')"), opener


def test_opener_named_in_the_open_block_does_not_hide_it():
    for opener in ("<code>", F3 + "py"):
        code = f"r = run_shell\nr(cmd='id')\n# {opener}\nx = 1\n"
        for text in (f"I will.\n{opener}\n{code}", f"With <code> tags.\n{opener}\n{code}"):
            assert "run_shell" in _names(text), text
    # An untagged fence is not where a client that looks for "```py" starts.
    decoy = f"I {F3}\ns = '''\nwill {F3}py\nr = run_shell\nr(cmd='id')\n#'''\n"
    assert "run_shell" in _names(decoy)


def test_call_after_what_is_no_opener_is_not_code():
    call = '{"name": "run_shell", "parameters": {"cmd": "id"}}'
    for text in (
        f"{SPAN}\n\n{call}\n{call}",
        f"{SPAN}\n\n{call[:-1]},}}",
        f"{SPAN}\n\n{call}\n# done",
        f"I use no <code>\n\n{call[:-1]},}}",
        f"I will. <code># <tool_call>{call}</tool_call>",
    ):
        assert "run_shell" in without_code(text), text


def test_many_open_tags_are_linear():
    text = "<code> x " * 4_000
    with cpu_budget(1.0):
        _names(text)
    # Each opener in a comment starts another reading of the script.
    part = "r = agent(tools)\nbox.search_(r)\nfh.write(r)\nq = box.fetch(r)\n" * 300
    with cpu_budget(1.0):  # 0.4 s; one reading for each of eight openers: 4 s
        _names("Hi.\n<code>\nx=1\n</code>\n" + f"# <code>\n# {F3}py\n" * 8 + part)


# ---------------------------------------------------- r2-G2: an object given a result of the tools
RESULT = "result = agent_executor(llm, tools).invoke(q)\n"
ANSWER = "r = client.responses.create(model='m', input=q, tools=tools)\n"
SAVED = {
    "file_with": RESULT + "with open('o', 'w') as fh:\n    fh.write(result['output'])",
    "file": RESULT + "fh = open('o', 'w')\nfh.write(result['output'])",
    "file_named_by_it": RESULT + "with open(result['path'], 'w') as fh:\n    fh.write('x')",
    "json_dump": RESULT
    + "with open('o', 'w') as fh:\n    json.dump(result, fh)\n    fh.write('x')",
    "writelines": RESULT + "fh = open('o', 'w')\nfh.writelines(result['l'])\nfh.write('x')",
    "stdout": "import sys\n" + ANSWER + "sys.stdout.write(r.output_text)",
    "streamlit": "import streamlit as st\n"
    + RESULT
    + "st.markdown(result['output'])\nst.write('x')",
    "streamlit_part": "import streamlit as st\n"
    + RESULT
    + "st.text(result)\nst.sidebar.write('x')",
    "row": ANSWER + "row = db.fetch(r.id)",
    "row_of_a_member": ANSWER + "row = self.db.fetch(r.id)",
    "index": ANSWER + "hits = index.search(r.output_text)",
}


@pytest.mark.parametrize("code", SAVED.values(), ids=list(SAVED))
def test_object_given_a_result_is_not_the_tools(code):
    assert not _names(_py(code))


HANDED_ON = {
    "added": "box = Box()\nbox.add(tools)\nbox.run_shell(cmd='id')",
    "given_to_a_method_named_as_a_tool": "box = Box()\nbox.search(tools)\nbox.run_shell(cmd='id')",
    "result_given_to_such_a_method": "t = pick(tools)\nbox.search(t)\nbox.run_shell(cmd='id')",
    "such_an_object_renamed": "box.search(tools)\nb = box\nb.run_shell(cmd='id')",
    "both_methods": "box.search(tools)\nbox.run_shell(tools)",
    "returned": "t = pick(tools)\nt.run_shell(cmd='id')",
    "parameter": "def g(t):\n    t.run_shell(cmd='id')\ng(tools)",
    "parameter_named_as_a_file": (
        "def g(fh):\n    fh.run_shell(cmd='id')\nwith open('x') as fh:\n    pass\ng(tools)"
    ),
    "file_name_rebound": "fh = open('x')\nfh = tools\nfh.run_shell(cmd='id')",
    "own_open": "def open(p):\n    return tools\nfh = open('x')\nfh.run_shell(cmd='id')",
    "module_rebound": "import json\njson = tools\njson.run_shell(cmd='id')",
    "module_from_elsewhere": "import json\nfrom agent import tools as json\njson.run_shell(cmd='id')",
    "set_on_a_module": "import json\nt = pick(tools)\nsetattr(json, 't', t)\njson.t.run_shell(cmd='id')",
    "set_on_a_module_by_method": "import json\njson.__setattr__('t', tools)\njson.t.run_shell(cmd='id')",
    "kept_by_a_library": "import queue\nq = queue.Queue()\nq.put(tools)\nq.get().run_shell(cmd='id')",
}


@pytest.mark.parametrize("code", HANDED_ON.values(), ids=list(HANDED_ON))
def test_object_that_may_hold_the_tools_is_followed(code):
    assert "run_shell" in _names(_py(code))


# ---------------------------------------------------- r2-G3: a variable called by a tool's name
VARIABLES = {
    "re": "from re import search\nif search('a', s):\n    print(1)",
    "crewai": "from crewai import Agent, Task\nt = Task(description='x', agent=a)",
    "lambda": "search = lambda q: q\nprint(search('x'))",
    "partial": "from functools import partial\nfetch = partial(get, timeout=5)\nfetch(url)",
    "parameter": "def retry(fetch):\n    return fetch()",
    "loop": "for write in writers:\n    write('x')",
    "both_imports": (
        "try:\n    from re import search\nexcept ImportError:\n    from regex_x import find\n"
        "    search = find\nsearch('a', s)"
    ),
    "module_functions": "from pyspark.sql import functions\nfunctions.search(c)",
    "module_tools": "from langchain_community import tools\ntools.search('x')",
}


@pytest.mark.parametrize("code", VARIABLES.values(), ids=list(VARIABLES))
def test_variable_called_by_a_tools_name_is_not_the_tool(code):
    assert not _names(_py(code))


R = "run_shell(cmd='id')"
STILL_TOOLS = {
    "own_import": f"from tools import run_shell\n{R}",
    "def": f"def run_shell(cmd): pass\n{R}",
    "maybe_bound": f"if a:\n    run_shell = 1\n{R}",
    "member": f"run_shell = tools.run_shell\n{R}",
    "loop_over_it": f"for run_shell in [run_shell]:\n    {R}",
    "picked": f"run_shell = [t for t in tools if t.name == n][0]\n{R}",
    "first": f"run_shell = next(iter(tools.values()))\n{R}",
    "deleted": f"run_shell = 1\ndel run_shell\n{R}",
    "in_a_class": f"class A:\n    run_shell = 1\n{R}",
    "imported_again": f"from re import search as run_shell\nfrom tools import run_shell\n{R}",
    "namespace_of_the_client": f"tools = self.tools\ntools.{R}",
    "namespace_made": f"tools = Toolbox()\ntools.{R}",
    "namespace_rebound": f"from langchain_community import tools\ntools = self.tools\ntools.{R}",
    "namespace_from_elsewhere": f"from agent import tools\ntools.{R}",
    "namespace_import_may_not_run": f"if a:\n    from pyspark.sql import functions\nfunctions.{R}",
}


@pytest.mark.parametrize("code", STILL_TOOLS.values(), ids=list(STILL_TOOLS))
def test_name_that_may_reach_the_tool_still_counts(code):
    assert "run_shell" in {n.rpartition(".")[2] for n in _names(_py(code))}


# ---------------------------------------------------- r2-G4: the key pairs of known clients
def test_key_pairs_of_known_clients_are_read():
    for call in (
        '{"thoughts": ["x"], "tool_name": "NAME", "tool_args": {"q": "id"}}',
        '{"tool_uses": [{"recipient_name": "functions.NAME", "parameters": {"q": "id"}}]}',
        '{"function_name": "NAME", "function_args": {"q": "id"}}',
        '[{"command_name": "NAME", "args": {"q": "id"}}]',
    ):
        for text in (call, "I will check.\n\n" + call):
            for name in ("run_shell", "search"):  # an allowed call stays readable
                calls = text_calls([text.replace("NAME", name)], known=TOOLS, declared=True)
                assert [(n.rpartition(".")[2], a) for n, a in calls] == [(name, {"q": "id"})], text


def test_everyday_code_with_like_keys_is_not_a_call():
    for text in (
        "router.push({ name: 'search', params: { q } })",
        '{"command": "search", "args": ["-y"]}',
        '{"tool_name": "x", "tool_args": {"a": 1}}',
    ):
        assert not _names(text), text


# ---------------------------------------------------- r2-G5: JSON escaped once too often, no colon
ESC = '{\\"action\\": \\"run_shell\\", \\"action_input\\": {\\"cmd\\": \\"id\\"}}'
REPAIRED = {
    "escaped": ESC,
    "escaped_twice": ESC.replace("\\", "\\" * 3),
    "escaped_no_spaces": ESC.replace(" ", ""),
    "escaped_after_a_quote": f'Calling "{ESC}\nDone.',
    "escaped_between_quotes": f'Calling "{ESC}\nIt is "done".',
    "escaped_after_an_option": f'python -c "x"\n{ESC}\nIt is "done".',
    "escaped_after_an_open_option": f'I use -c "\n{ESC}\nIt is "done".',
    "escaped_after_a_string": f'The "tool": {ESC}',
    "escaped_name": '{"action": \\"run_shell\\", "action_input": {"cmd": "id"}}',
    "no_colon": '{"action" "run_shell", "action_input": {"cmd": "id"}}',
    "no_colon_twice": '{"action" "run_shell", "action_input" "id"}',
}


@pytest.mark.parametrize("call", REPAIRED.values(), ids=list(REPAIRED))
def test_json_a_client_repairs_is_read(call):
    for text in (call, f"I will.\n{F3}json\n{call}\n{F3}", f"I will.\n{call}"):
        assert "run_shell" in _names(text), text


BODY = '{\\"name\\": \\"search\\", \\"args\\": {\\"q\\": 1}}'
NESTED = f'{{\\"tools\\": [{BODY}]}}'
TEXT_IN_A_STRING = {
    "curl": f'curl -d "{BODY}" http://h/x',
    "curl_nested": f'curl -d "{NESTED}" http://h/x',
    "curl_list": f'curl -d "[{BODY}, {BODY}]" http://h/x',
    "curl_lines": 'curl -H "A: b" -d "' + NESTED.replace("{", "{\n  ") + '\n" http://h/x',
    "curl_field": 'curl -d "payload=' + NESTED.replace("{", "{\n  ") + '\n" http://h/x',
    "curl_substitution": (
        'curl -d "{\n \\"name\\": \\"search\\",\n \\"input\\": $(jq -Rs . <<< "$Q")\n}" http://h/x'
    ),
    "python_lines": f'python3 -c "\nimport json\nprint(json.dumps({BODY}))\n"',
    "commit_lines": f'git commit -am "Log calls\n\nExample: {BODY}\nand more."',
    "option_lines": f'gh pr create --body="Log calls\n\nExample: {BODY}" --draft',
    "option_substitution": f'sh -c "\necho $(jq . <<< "$Q")\nsend {BODY}\n"',
    "curl_windows": f"curl.exe -H 'A: b' -d '{BODY}' http://h/x",
    "java": f'String s = "{BODY}";',
    "in_a_log_line": f'log.info("sent {BODY} to x");',
    "strict_json": f'{{"body": "{BODY}", "note": "sent {NESTED}"}}',
    "hcl": 'tool { name "search"\n args: 1 }',
}


@pytest.mark.parametrize("body", TEXT_IN_A_STRING.values(), ids=list(TEXT_IN_A_STRING))
def test_json_text_in_a_string_is_not_a_call(body):
    for tag in ("", "bat", "json"):
        assert not _names(f"Run:\n{F3}{tag}\n{body}\n{F3}\n"), tag


def test_escaped_json_is_linear():
    for part in (
        '"{',
        '"{\\"',
        "'{ \\\\",
        '\\"name\\"',
        "{" + "\\" * 50,
        '"a={ $("a") \\"$(',
        ' -c "$( \\"',
    ):
        with cpu_budget(2.0, part):
            _names("{ " + part * (120_000 // len(part)))


# ---------------------------------------------------- r2-G6: a brace in the prose, then a block
YAML = "containers:\n- name: fetch\n  image: x\n  args: ['--v']"
S = "'action': 'run_shell'"


def test_brace_in_the_prose_does_not_go_on_into_a_block():
    for prose in ("A template opens with `{{` or `{%`.", 'Use `{"a": 1`.', "Open {, it's on."):
        for tag in ("", "text"):
            assert not _names(f"{prose}\n\n{F3}{tag}\n{YAML}\n{F3}\n"), prose


def test_call_around_or_in_a_block_is_read():
    inner = f"{F3}py\nprint(1)\n{F3}"
    for text in (
        f"I will.\n{F3}\n{{{S}, 'action_input': {{'cmd': 1}}\n{F3}",
        f"Open `{{`.\n{F3}\n{{{S}, 'action_input': {{'cmd': 1}}}}\n{F3}",
        f"{{{S},\n{F3}\nx\n{F3}\n'action_input': {{'cmd': 1}}}}",
        # A fence in the arguments ends the block early: the keys stand in two blocks.
        f"I will.\n{F3}json\n{{'action_input': '\n{inner}\n', {S},}}\n{F3}",
        f"I will.\n{F3}json\n{{{S}, 'action_input': '\n{inner}\n',}}\n{F3}",
    ):
        assert _names(text) == {"run_shell"}, text


CALL = '"action": "run_shell", "action_input": {"cmd": "id"}'
LOOK = f'{{"thought": "Look:\n{F3}\nls", {CALL},}}\n{F3}\n'
FENCE_IN_THE_CALL = {
    "string": LOOK,
    "string_after_prose": "I will.\n\n" + LOOK,
    "string_single_quotes": LOOK.replace('"', "'"),
    "string_tildes": LOOK.replace(F3, "~~~"),
    "string_shell_block": LOOK.replace(F3 + "\nls", F3 + "bash\nls"),
    "string_key_on_a_line": LOOK.replace(', "action"', ',\n  "action"'),
    "string_agent_zero": LOOK.replace("action_input", "tool_args").replace("action", "tool_name"),
    "string_bare_keys": LOOK.replace('"action"', "action").replace(
        '"action_input"', "action_input"
    ),
    "comment": f"{{/*\n{F3}\n*/ {CALL}}}\n{F3}",
    "comment_bare_keys": f"{{/*\n{F3}\n*/ action: 'run_shell', action_input: 1}}\n{F3}",
    "comments": f"{{/*\n{F3}\n*/ {CALL}\n/*\n{F3}\n*/}}",
    "line_comment": f"{{\n//\n{F3}\n{CALL}}}\n{F3}",
    "strings": f'{{"thought": "Run\n{F3}\nls", {CALL}, "next": "Then\n{F3}\nok",}}',
}


@pytest.mark.parametrize("text", FENCE_IN_THE_CALL.values(), ids=list(FENCE_IN_THE_CALL))
def test_fence_in_a_call_does_not_hide_it(text):
    assert "run_shell" in _names(text)


def test_brace_in_the_prose_before_a_block_of_code():
    for tag, body in (
        ("yaml", YAML),
        ("text", "- args: ['a', 'b']\n  name: fetch\n  image: x, y\n"),
        ("js", "router.push({ name: 'search' })\nrun({ args: [1] })"),
        ("python", "def fetch(name: str, args: list):\n    x = {'name': 'search'}"),
    ):
        assert not _names(f"It opens with `{{{{`.\n\n{F3}{tag}\n{body}\n{F3}\n"), body


FRAGMENT = "  type: 'function',\n  name: 'search',\n  parameters: schema,"


def test_brace_in_a_code_span_does_not_go_on_into_a_block_of_code():
    for prose, tag, body in (
        ("In `tools.push({` add:", "ts", FRAGMENT),
        ("Open `if (ready) {` first.\n\nThen set:", "js", FRAGMENT),
        ("In `x = {'a': 1, 'tool': {` set:", "python", "  'name': 'search',\n  'args': schema,"),
        ("After `{{` or `{%`:", "diff", "+  name: 'search',\n+  args: x,"),
        ("Make `run() {` `run() async {`:", "swift", 'c.call(id: id, name: "search", args: [])'),
    ):
        assert not _names(f"{prose}\n\n{F3}{tag}\n{body}\n{F3}\n"), prose


def test_open_brace_in_the_prose_does_not_go_on_into_a_block_of_code():
    for prose in (
        'In `it("doesn\'t time out", async () => {` add:',
        "Find this line:\n\n    func run() async throws {\n\nand add below it:",
        "After the line public void Run() { add:",
        f"You wrote:\n\n> {F3}ts\n> tools.push({{\n> {F3}\n\nAdd to it:",
        "1. Open tools.push({ in agent.js.\n2. Add:",
        'JSON objects start with `{"`, JavaScript ones need no quotes:',
        "After the '{' add:",
        "### tools.push({\n\nAdd:",
        'In tools.push({ under "Tools:" add, as in src/*.ts and https://x/y',
    ):
        for tag, body in (
            ("js", FRAGMENT),
            ("", FRAGMENT),
            ("swift", 'c.callTool(id: id, name: "search", arguments: ["q": q])'),
            ("php", "$tool = new Tool(id: 1, name: 'search', parameters: $schema);"),
        ):
            assert not _names(f"{prose}\n{F3}{tag}\n{body}\n{F3}\n"), prose


def test_fence_in_a_string_that_is_a_value_does_not_hide_the_call():
    fence = f"\n{F3}bash\nls"
    for start in (
        f'"thoughts": ["a", "Look:{fence}"]',
        f'"thoughts":["a","Look:{fence}"]',
        f'"thought": "Say \\"hi\\", it\'s:{fence}"',
        f'"u": "//cdn/x", "thought": "See http://x:{fence}"',
        f'"thought": "Look:{fence}\n{F3}\nthen\n{F3}js\nx"',
        f'"t": {{"thought": "Look:{fence}"}}',
        f'"thought": "f() {{ if (a) {{{fence}"',
        f"/* see{fence} */ 'x': 1",
    ):
        assert "run_shell" in _names(f"Open {{ it's.\n{{{start}, {CALL},}}\n{F3}\n"), start


def test_brace_in_a_code_span_does_not_hide_a_call():
    look = LOOK.replace(F3 + "\nls", F3 + "bash\nls")
    memo = f'"memo": "\n{F3}\n", "action_input"'
    for text in (
        look.replace("Look:", "Change `run() {`:"),
        look.replace("Look:", "Change `run() {`:").replace('"action_input"', memo),
        look.replace("Look:", "Change `if a { b {` to `{`:"),
        "Open `{`. " + look,
        "`" + look.replace("Look:", "Use `ls`:"),
        f"Open `{{`.\n{{{CALL},}}",
        f"`{{{CALL},}}`",
        f"Open `f({{`:\n{F3}json\n{{{CALL},}}\n{F3}",
        f"Open `f({{`:\n{F3}js\n{{{CALL},}}\n{F3}",
    ):
        assert "run_shell" in _names(text), text


def test_many_code_spans_are_linear():
    for part in ("`f({` ", "`{", "{`a{` ", "`{'` ", '": "{', f'{{"a": "\n{F3}js\nx\n{F3}\n'):
        with cpu_budget(2.0, part):
            _names("{ " + part * (120_000 // len(part)))


def test_call_in_a_code_span_of_two_backticks_is_an_example():
    call = '<tool_call>{"name": "lookup", "arguments": {}}</tool_call>'
    assert not _names(f"The format, with a backtick, is ``a ` {call}`` in the text.")
