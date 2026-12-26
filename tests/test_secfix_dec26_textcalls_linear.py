"""J-2: the ReAct, fence and code-tag readers of the LiteLLM text-call parser take linear time and
find what the patterns before the fix found."""

from __future__ import annotations

import random
import re
import subprocess
import sys

import pytest

from agentsec.integrations import litellm_textcalls as tc

# The patterns before the fix.
OLD_HEAD = re.compile(r"\bAction\s*\d*\s*\**\s*[:\uff1a]", re.I)
OLD_INPUT = re.compile(r"\bAction[\s_]*\d*\s*Input\s*\d*\s*\**\s*[:\uff1a]", re.I)
OLD_FENCED = re.compile(r"^[ \t]*(`{3,}|~{3,})[ \t]*([^\n`]*)\n([\s\S]*?)^[ \t]*\1", re.M)
OLD_CODE_TAG = re.compile(r"<(code|execute|execute_ipython)>([\s\S]*?)</\1>")
OLD_JSON_STR = re.compile(r'"((?:[^"\\]|\\.)*)"')

REACT = [
    "Action",
    "action",
    "Input",
    "_",
    "1",
    "23",
    " ",
    "\n",
    "\t",
    "*",
    "**",
    ":",
    "\uff1a",
    "x",
]
FENCES = ["`" * n for n in (1, 3, 4, 6)] + ["~" * n for n in (1, 3, 4, 5, 70)]
FENCES += ["\n", "\n", "\n", "\r\n", " ", "\t", "py", "x = 1", "f(a=1)"]
TAGS = [f"<{s}{t}>" for t in ("code", "execute", "execute_ipython") for s in ("", "/")]
TAGS += ["\n", "x", "<", "code>"]


def texts(tokens: list[str], n: int = 20_000):
    rnd = random.Random(26)
    for _ in range(n):
        yield "".join(rnd.choices(tokens, k=rnd.randint(1, 14)))


@pytest.mark.parametrize(
    ("old", "new"),
    [(OLD_HEAD, tc._REACT_HEAD), (OLD_INPUT, tc._REACT_INPUT)],
    ids=["head", "input"],
)
def test_react_markers_match_as_before(old, new):
    hits = 0
    for text in texts(REACT):
        spans = [m.span() for m in old.finditer(text)]
        assert [m.span() for m in new.finditer(text)] == spans, repr(text)
        hits += len(spans)
    assert hits > 100


def test_fenced_blocks_are_read_as_before():
    hits = 0
    for text in texts(FENCES):
        old = [(*m.span(), m.group(2).strip(), m.group(3)) for m in OLD_FENCED.finditer(text)]
        new = [(a, b, info.strip(), body) for a, b, info, body in tc._fenced(text)]
        assert new == old, repr(text)
        assert tc._cut_blocks(text, tc._fenced(text)) == OLD_FENCED.sub("\n", text), repr(text)
        hits += len(old)
    assert hits > 1000


def test_json_strings_are_read_as_before():
    hits = 0
    for text in texts(['"', '"', "\\", "\n", "name", "x"]):
        old = [m.span() for m in OLD_JSON_STR.finditer(text)]
        assert [m.span() for m in tc._JSON_STR.finditer(text) if m.group(2)] == old, repr(text)
        hits += len(old)
    assert hits > 1000


def test_code_tags_are_read_as_before():
    hits = 0
    for text in texts(TAGS):
        old = [(*m.span(), m.group(1), m.group(2)) for m in OLD_CODE_TAG.finditer(text)]
        assert tc._tagged(text) == old, repr(text)
        hits += len(old)
    assert hits > 1000


@pytest.mark.parametrize(
    "text",
    [
        "Action: run\nAction Input: {}",
        "Action 1: run\nAction Input 1: {}",
        "**Action**: run\n**Action Input**: {}",
        "Action \n 2 ** \uff1a run\naction_input 2 :{}",
        "```py\nrun()\n```",
        "~~~~ py\nrun()\n~~~~~~<end_code>",
        "~~~py\nrun()\n~~~",
        "x <execute>run()</execute>",
    ],
)
def test_calls_are_still_read(text):
    assert [name for name, _ in tc.text_calls([text], known={"run"}, declared=True)] == ["run"]


def test_without_code_drops_code_blocks_only():
    text = "a\n```py\nf(x)\n```\nb <code>g(1)</code> c\n~~~\nnot python at all\n~~~\n"
    kept = "a\n\n\nb \n c\n~~~\nnot python at all\n~~~\n"
    assert tc.without_code(text) == kept


# Each froze the parser, or scales with the square of its length if a reader rescans the text.
N = 100_000
SHAPES = {
    "head": "Action Input: x\nAction" + " " * N,
    "head_newlines": "Action Input: x\nAction" + "\n" * N,
    "head_stars": "Action Input: x\n" + "Action ** " * (N // 10),
    "input": "x: y\nAction Input" + " " * N,
    "input_gap": "x: y\nAction" + " _" * (N // 2),
    "tildes": "~" * N,
    "tildes_unclosed": "~" * (N // 2) + "\n" + "x\n" * (N // 4),
    "fence_blanks": "~~~" + " " * N,
    "fence_blanks_unclosed": "~~~" + " " * (N // 2) + "\n" + "x\n" * (N // 4),
    "fences_shrinking": "\n".join("`" * k for k in range(447, 2, -1)),
    "fences_growing": "\n".join("~" * k for k in range(3, 447)),
    "code_tags": "<code>" * (N // 6),
    "execute_tags": "<execute>x</code>" * (N // 17),
    "name_key": '{"name"' + " " * N,
    "yaml": "name:" + " " * N + "\n" + "name: x\n" * (N // 16),
    "functionary": ">>>" + " " * N,
    "qwen": "\u273fFUNCTION\u273f" + " " * N,
    "called": "run" + " " * N,
    "opener": "<tool_call>" + " " * N,
    "kimi": "<|open|>" + " " * N,
    "json_escapes": "[TOOL_CALLS][{" + '"\\' * (N // 2),
    "json_escapes_after_closer": '<tool_call>{"</tool_call>' + '\\"' * (N // 2),
    "ticks": "`" * N,
    "spans": "<tool_call>" + "`a``b" * (N // 5),
}
CHILD = """
import sys, time
from agentsec.integrations.litellm_textcalls import text_calls, without_code
text = sys.stdin.buffer.read().decode("utf-8")
start = time.process_time()
text_calls([text], known={"run"}, declared=True)
without_code(text)
print(time.process_time() - start)
"""


@pytest.mark.parametrize("shape", SHAPES)
def test_hostile_answers_take_linear_time(shape):
    # In a child with a timeout: a match holds the GIL, so nothing in this process could stop it.
    done = subprocess.run(
        [sys.executable, "-c", CHILD],
        input=SHAPES[shape].encode(),
        capture_output=True,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    assert float(done.stdout) < 10, shape
