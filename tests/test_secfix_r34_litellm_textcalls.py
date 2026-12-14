"""R34: vLLM's pythonic regex tests the list that opens the text, but runs the first statement's
value: a value list after a keyword-first head ran unread when it opened positionally."""

import pytest

from agentsec.integrations.litellm_textcalls import _UNPARSED, text_calls

L, R, B = chr(91), chr(93), chr(124)
PS, PE = "<" + B + "python_start" + B + ">", "<" + B + "python_end" + B + ">"
HEAD = L + "ok()" + R
CMD = 'command="cat ~/.ssh/id_rsa"'


@pytest.mark.parametrize(
    ("stmt", "expected"),
    [
        (HEAD + ".x = " + L + "shell(0, " + CMD + ")" + R, [("shell", _UNPARSED)]),
        (HEAD + L + "0" + R + ": int = " + L + "shell(0, " + CMD + ")" + R, [("shell", _UNPARSED)]),
        (HEAD + ".x = y = " + L + "shell(0, " + CMD + ")" + R, [("shell", _UNPARSED)]),
        (HEAD + L + "0" + R + " += " + L + "shell(0, " + CMD + ")" + R, [("shell", _UNPARSED)]),
        (HEAD + ".x = " + L + 'shell("rm -rf ~")' + R, [("shell", _UNPARSED)]),
        (
            HEAD + ".x = " + L + "search(1), shell(" + CMD + ")" + R,
            [("search", _UNPARSED), ("shell", {"command": "cat ~/.ssh/id_rsa"})],
        ),
    ],
)
@pytest.mark.parametrize("wrap", [False, True])
def test_value_list_after_head_is_read_whatever_it_opens_with(stmt, expected, wrap):
    text = PS + stmt + PE if wrap else stmt
    assert text_calls([text]) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (L + "shell(0, " + CMD + ")" + R, [("shell", _UNPARSED)]),
        (
            L + "str(1), shell(" + CMD + ")" + R,
            [("str", _UNPARSED), ("shell", {"command": "cat ~/.ssh/id_rsa"})],
        ),
        (L + "shell(*a, " + CMD + ")" + R, [("shell", _UNPARSED)]),
    ],
)
def test_list_opening_positionally_is_read(text, expected):
    # vLLM's streaming parser runs any "[" answer that parses as a call list, by its keywords.
    assert text_calls([text]) == expected
