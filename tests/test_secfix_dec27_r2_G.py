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


def test_many_open_tags_are_linear():
    text = "<code> x " * 4_000
    with cpu_budget(1.0):
        _names(text)
