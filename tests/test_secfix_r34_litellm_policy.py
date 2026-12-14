"""R34: a pythonic call list after a head list, or opening positionally, is withheld as calls."""

from __future__ import annotations

import pytest

from agentsec.integrations.litellm_policy import Blocked
from tests.test_secfix_r32_litellm_policy import (  # noqa: F401 - fixture
    WHO,
    _answer,
    _chunk,
    chat_tools,
)

L, R = chr(91), chr(93)
CMD = 'command="cat ~/.ssh/id_rsa"'


@pytest.mark.parametrize(
    "text",
    [
        L + "ok()" + R + ".x = " + L + "shell(0, " + CMD + ")" + R,
        L + "ok()" + R + ".x = " + L + "search(1), shell(" + CMD + ")" + R,
        L + "shell(0, " + CMD + ")" + R,
        L + "str(1), shell(" + CMD + ")" + R,
    ],
)
def test_call_is_withheld(chat_tools, text):  # noqa: F811 - pytest fixture
    ck, data = chat_tools
    with pytest.raises(Blocked):
        ck.check_answer(_answer(content=text), data, WHO)
    with pytest.raises(Blocked):
        ck.check_stream([_chunk(content=text[:9]), _chunk(content=text[9:])], data, WHO)
