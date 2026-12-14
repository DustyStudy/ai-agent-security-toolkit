"""R33: a pythonic call list as the value of an assignment ([ok(a=1)].x = [f(a=1)]) was read as
no call, though vLLM takes the first statement's ``value`` whatever the statement; and a call
with an integer too long for JSON text crashed the reader."""

import pytest

from agentsec.integrations.litellm_textcalls import _UNPARSED, text_calls

L, R, B = chr(91), chr(93), chr(124)
PS, PE = "<" + B + "python_start" + B + ">", "<" + B + "python_end" + B + ">"
HEAD = L + "ok(a=1)" + R
RHS = L + 'delete_repo(name="prod")' + R
READ = [("delete_repo", {"name": "prod"})]


@pytest.mark.parametrize(
    "stmt",
    [
        HEAD + ".x = " + RHS,
        HEAD + L + "0" + R + " = " + RHS,
        HEAD + L + "0" + R + " += " + RHS,
        HEAD + ".x: int = " + RHS,
        HEAD + ".x = y = " + RHS,
        HEAD + ".x = " + RHS + "  # done",
    ],
)
@pytest.mark.parametrize("wrap", [False, True])
def test_call_list_assigned_is_read_as_vllm_runs_it(stmt, wrap):
    text = PS + stmt + PE if wrap else stmt
    assert text_calls([text]) == READ


@pytest.mark.parametrize(
    "text",
    [
        HEAD + ".x: int",  # no value: vLLM reads nothing
        HEAD + ".x = 1",
        HEAD + ".x = " + L + "1, 2" + R,
    ],
)
def test_assignment_of_no_call_list_stays_text(text):
    assert text_calls([text]) == []


def test_assigned_list_opening_positionally_is_read():
    # r33 review: vLLM's regex tests the head list, so the value list runs however it opens.
    assert text_calls([HEAD + ".x = " + L + "len(items)" + R]) == [("len", _UNPARSED)]


@pytest.mark.parametrize(
    "value",
    [
        "0x" + "f" * 5000,
        "0o" + "7" * 7000,
        "0b" + "1" * 20000,
        L + "0x" + "f" * 5000 + R,
        "{0x" + "f" * 5000 + ": 1}",
    ],
)
def test_integer_too_long_for_json_is_refused(value):
    assert text_calls([L + "f(a=" + value + ")" + R]) == [("f", _UNPARSED)]
