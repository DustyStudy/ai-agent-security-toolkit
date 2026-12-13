"""PR 243 review, round 3: written calls counted per chat choice (P1), tool weight for a split
tag by occurrence, not by text (P2), and an answer's thoughts joined in the order shown (P3)."""

from __future__ import annotations

from typing import Any

from agentsec.integrations.litellm_policy import _upstream_joins
from tests.conftest import fake_aws_key
from tests.test_litellm_policy import (
    WHO,
    _blocked,
    _chat,
    _data,
    _final,
    _request,
    setup,  # noqa: F401  (fixture)
)
from tests.test_pr243_policy import LONG, SPLIT, _counting

ONE_CALL = """
version: 1
tools:
  search:
    max_calls: 1
    args:
      q: {type: string, max_length: 200}
"""
CALL = '<tool_call>\n{"name": "search", "arguments": {"q": "vpn"}}\n</tool_call>'


def _choices(*contents: str) -> dict[str, Any]:
    return {
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "choices": [
            {"index": i, "finish_reason": "stop", "message": {"role": "assistant", "content": c}}
            for i, c in enumerate(contents)
        ],
    }


def test_one_written_call_in_one_choice_passes(setup) -> None:  # noqa: F811
    checker = setup(ONE_CALL)
    assert checker.check_answer(_choices(CALL), _request(checker, _chat("hi")), WHO) == []


def test_same_written_call_in_two_choices_counts_twice(setup) -> None:  # noqa: F811
    checker = setup(ONE_CALL)
    data = _request(checker, _chat("hi"))
    _blocked("tool_call_withheld", checker.check_answer, _choices(CALL, CALL), data, WHO)


def test_one_call_split_across_text_blocks_counts_once(setup) -> None:  # noqa: F811
    """Its blocks and their join are views of one answer: one call, not two."""
    checker = setup(ONE_CALL)
    view = {
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "content": [{"type": "text", "text": CALL[:20]}, {"type": "text", "text": CALL[20:]}],
    }
    assert checker.check_answer(view, _request(checker, _chat("hi")), WHO) == []


def _quoted_results() -> list[dict[str, Any]]:
    """Each half of a split tool tag in a separate tool result, then a user quoting both."""
    calls = [
        {"id": f"t{i}", "type": "function", "function": {"name": "search", "arguments": "{}"}}
        for i in (1, 2)
    ]
    return [
        {"role": "user", "content": "hi"},
        {"role": "assistant", "content": None, "tool_calls": calls},
        {"role": "tool", "tool_call_id": "t1", "content": SPLIT[0]},
        {"role": "tool", "tool_call_id": "t2", "content": SPLIT[1]},
        {"role": "assistant", "content": "done"},
        {"role": "user", "content": [{"type": "text", "text": p} for p in SPLIT]},
    ]


def test_user_quoting_two_tool_results_gets_no_tool_weight(setup) -> None:  # noqa: F811
    _request(setup(), _data(messages=_quoted_results()))
    assert _final(setup(), {"messages": _quoted_results()}) is None


def test_tool_result_strings_are_marked_per_result() -> None:
    joins = _upstream_joins({"messages": _quoted_results()}, turns=True)
    marks = [getattr(t, "at", None) for _, group in joins for t in group]
    # Two results, each its own; the user's quotation of them is not one.
    assert marks == [None, 0, 1, None, None, None]


def _view(*blocks: dict[str, Any]) -> dict[str, Any]:
    return {
        "type": "message",
        "role": "assistant",
        "model": "claude",
        "content": list(blocks),
        "stop_reason": "end_turn",
    }


def _thought(text: str) -> dict[str, Any]:
    return {"type": "thinking", "thinking": text, "signature": "c2ln"}


def test_split_secret_with_a_thought_after_the_text_is_caught(setup) -> None:  # noqa: F811
    secret = fake_aws_key()
    checker = setup()
    data = _request(checker, _chat("hi"))
    view = _view(
        _thought(f"key {secret[:8]}"),
        {"type": "text", "text": f"{secret[8:]} done"},
        _thought("ok"),
    )
    _blocked("output_blocked", checker.check_answer, view, data, WHO)


def test_thoughts_around_the_text_do_not_each_rescan_it(setup, monkeypatch) -> None:  # noqa: F811
    checker = setup()
    data = _request(checker, _chat("hi"))
    seen = _counting(monkeypatch, checker)
    thoughts = [_thought("ok")] * 15
    checker.check_answer(_view(*thoughts, {"type": "text", "text": LONG}, *thoughts), data, WHO)
    assert sum(LONG in s for s in seen) <= 3, len(seen)
