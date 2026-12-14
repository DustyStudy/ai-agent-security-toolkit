"""R33: an assigned pythonic call list and one with an over-long integer are withheld as calls."""

from __future__ import annotations

import pytest

from agentsec.integrations.litellm_policy import Blocked
from tests.test_secfix_r32_litellm_policy import WHO, _answer, chat_tools  # noqa: F401 - fixture

L, R = chr(91), chr(93)


@pytest.mark.parametrize(
    "text",
    [
        L + "ok(a=1)" + R + ".x = " + L + 'delete_repo(name="prod")' + R,
        L + "ok(a=1)" + R + L + "0" + R + " += " + L + 'delete_repo(name="prod")' + R,
        L + "f(a=0x" + "f" * 5000 + ")" + R,
    ],
)
def test_call_is_withheld(chat_tools, text):  # noqa: F811 - pytest fixture
    ck, data = chat_tools
    with pytest.raises(Blocked):
        ck.check_answer(_answer(content=text), data, WHO)
