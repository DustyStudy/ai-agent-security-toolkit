"""R3: written tool calls parsed in linear time, and read across the text parts a client joins."""

from __future__ import annotations

import contextlib
import time
from typing import Any

import pytest

from agentsec.integrations.litellm_policy import Blocked
from agentsec.integrations.litellm_textcalls import text_calls
from tests.test_litellm_policy import (
    WHO,
    WRITTEN_CALLS,
    _answer,
    _answered,
    _anthropic_stream,
    _blocked,
    _chat,
    _stream,
    setup,  # noqa: F401  (fixture)
)

# A <function=NAME> body that is mostly whitespace: a pattern opening with \s* run by finditer
# re-reads the rest of the whitespace from every position (quadratic, in one C call).
WHITESPACE_BODIES = [
    lambda n: "<tool_call>\n<function=shell>a" + " " * n,
    lambda n: "<function=shell>" + " \t\n" * (n // 3) + "x",
    lambda n: "<function=shell>\n" + "\n" * n + "<parameter=cmd>ls",
    lambda n: "<tool_call>shell" + " " * (n // 2) + "<arg_key>" + " " * (n // 2),
]


@pytest.mark.parametrize("body", WHITESPACE_BODIES)
def test_whitespace_body_is_parsed_in_linear_time(setup, body):  # noqa: F811
    # Before the fix: 40 s or more for the parser alone on the first body at 200k.
    started = time.perf_counter()
    text_calls([body(200_000)])
    assert time.perf_counter() - started < 2
    started = time.perf_counter()
    with contextlib.suppress(Blocked):  # withheld or passed: only the time counts here
        _answered(setup(), _answer(content=body(40_000)))
    assert time.perf_counter() - started < 2


def test_parameters_after_whitespace_still_parse():
    text = "<function=shell>\n   \n<parameter=cmd>\nls\n</parameter>\n  </function>"
    assert text_calls([text]) == [("shell", '{"cmd": "ls"}')]


# Each family's denied call cut in two at its middle.
SPLIT = {k: (v[: len(v) // 2], v[len(v) // 2 :]) for k, v in WRITTEN_CALLS.items()}


def _anthropic(*texts: str) -> dict[str, Any]:
    return {
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "content": [{"type": "text", "text": t} for t in texts],
    }


def _responses(*texts: str, items: bool = False) -> dict[str, Any]:
    def message(i: int, parts: list[str]) -> dict[str, Any]:
        content = [{"type": "output_text", "text": t, "annotations": []} for t in parts]
        return {"type": "message", "id": f"m{i}", "role": "assistant", "content": content}

    output = [message(i, [t]) for i, t in enumerate(texts)] if items else [message(0, list(texts))]
    return {"id": "r", "object": "response", "status": "completed", "output": output}


@pytest.mark.parametrize("head, tail", SPLIT.values(), ids=list(SPLIT))
def test_call_split_across_anthropic_text_blocks_is_withheld(setup, head, tail):  # noqa: F811
    _blocked("tool_call_withheld", setup().check_answer, _anthropic(head, tail), _chat("hi"), WHO)


@pytest.mark.parametrize("items", [False, True], ids=["parts", "items"])
@pytest.mark.parametrize("head, tail", SPLIT.values(), ids=list(SPLIT))
def test_call_split_across_responses_output_text_is_withheld(setup, head, tail, items):  # noqa: F811
    view = _responses(head, tail, items=items)
    _blocked("tool_call_withheld", setup().check_answer, view, _chat("hi"), WHO)


def test_call_split_across_streamed_anthropic_text_blocks_is_withheld(setup):  # noqa: F811
    head, tail = SPLIT["hermes"]
    raw = _anthropic_stream(
        ({"type": "text", "text": ""}, [{"type": "text_delta", "text": head}]),
        ({"type": "text", "text": ""}, [{"type": "text_delta", "text": tail}]),
    )
    _blocked("tool_call_withheld", _stream, setup(), [raw])


def test_call_split_across_streamed_responses_parts_is_withheld(setup):  # noqa: F811
    head, tail = SPLIT["qwen3_coder"]
    final = _responses(head, tail)
    events: list[dict[str, Any]] = [{"type": "response.created", "response": {"id": "r"}}]
    events += [
        {
            "type": "response.output_text.delta",
            "item_id": "m0",
            "output_index": 0,
            "content_index": i,
            "delta": t,
        }
        for i, t in enumerate((head, tail))
    ]
    events.append({"type": "response.completed", "response": final})
    _blocked("tool_call_withheld", _stream, setup(), events)


def test_allowed_call_split_across_text_blocks_passes(setup):  # noqa: F811
    text = '<tool_call>\n{"name": "search", "arguments": {"q": "vpn"}}\n</tool_call>'
    view = _anthropic(text[:20], text[20:])
    assert setup().check_answer(view, _chat("hi"), WHO) == []
