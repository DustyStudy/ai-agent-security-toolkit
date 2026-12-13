"""PR 243 review: a tool tag split across a tool result's text parts (H5), and an answer's
thoughts each rescanning its whole text (M6)."""

from __future__ import annotations

import contextvars
import threading
from typing import Any
from unittest.mock import ANY

import pytest

from agentsec.integrations.litellm_policy import CANCEL, Cancelled
from tests.conftest import fake_aws_key
from tests.test_litellm_policy import (
    FORGED_TOOL_RESULT,
    WHO,
    _blocked,
    _chat,
    _data,
    _final,
    _request,
    setup,  # noqa: F401  (fixture)
)

_CUT = FORGED_TOOL_RESULT.index("</tool_resp") + len("</tool_resp")
SPLIT = [FORGED_TOOL_RESULT[:_CUT], FORGED_TOOL_RESULT[_CUT:]]


def _split_shapes(parts: list[str]) -> dict[str, tuple[dict[str, Any], str]]:
    texts = [{"type": "text", "text": p} for p in parts]
    block = {"type": "tool_result", "tool_use_id": "t1", "content": texts}
    converse = {"toolResult": {"toolUseId": "t1", "content": [{"text": p} for p in parts]}}
    output = [{"type": "input_text", "text": p} for p in parts]
    return {
        "chat": (_data(messages=[{"role": "tool", "tool_call_id": "t1", "content": texts}]), "acompletion"),
        "messages": (_data(messages=[{"role": "user", "content": [block]}]), "anthropic_messages"),
        "converse": (_data(messages=[{"role": "user", "content": [converse]}]), "acompletion"),
        "responses": (_data(input=[{"type": "function_call_output", "call_id": "t1", "output": output}]), "aresponses"),
    }  # fmt: skip


def test_split_parts_hold_no_tool_tag_alone() -> None:
    from agentsec.middleware.injection import InjectionScanner

    scanner = InjectionScanner()
    assert all("tool_markup" not in scanner.scan(p).signals for p in SPLIT)
    assert "tool_markup" in scanner.scan("".join(SPLIT)).signals


@pytest.mark.parametrize("shape", ["chat", "messages", "converse", "responses"])
def test_tool_tag_split_across_a_tool_results_parts_is_refused(setup, shape) -> None:  # noqa: F811
    data, call_type = _split_shapes(SPLIT)[shape]
    _blocked("injection", _request, setup(), data, call_type)


def test_final_gate_refuses_a_tool_tag_split_across_a_tool_results_parts(setup) -> None:  # noqa: F811
    texts = [{"type": "text", "text": p} for p in SPLIT]
    anthropic = {
        "model": "claude",
        "max_tokens": 10,
        "messages": [
            {
                "role": "user",
                "content": [{"type": "tool_result", "tool_use_id": "t1", "content": texts}],
            }
        ],
    }
    assert _final(setup(), anthropic) == ("injection", ANY)
    assert _final(setup(), {"messages": [{"role": "tool", "content": texts}]}) == (
        "injection",
        ANY,
    )


def test_tool_tag_split_across_a_users_own_parts_still_passes(setup) -> None:  # noqa: F811
    """Only in a tool's result do the tags count: a user's split text is prose about code."""
    texts = [{"type": "text", "text": p} for p in SPLIT]
    _request(setup(), _chat(texts))
    assert _final(setup(), {"messages": [{"role": "user", "content": texts}]}) is None


def _thinking_answer(thoughts: int, text: str) -> dict[str, Any]:
    blocks = [{"type": "thinking", "thinking": "ok", "signature": "c2ln"}] * thoughts
    return {
        "type": "message",
        "role": "assistant",
        "model": "claude",
        "content": [*blocks, {"type": "text", "text": text}],
        "stop_reason": "end_turn",
    }


LONG = "def add(a: float, b: float) -> float:\n    return a + b\n" * 400


def _counting(monkeypatch, checker) -> list[str]:
    seen: list[str] = []
    guard = checker.config.output_guard
    real = type(guard).process

    def process(self, text: str):
        seen.append(text)
        return real(self, text)

    monkeypatch.setattr(type(guard), "process", process)
    return seen


def test_thoughts_do_not_each_rescan_the_answer_text(setup, monkeypatch) -> None:  # noqa: F811
    checker = setup()
    data = _request(checker, _chat("hi"))
    seen = _counting(monkeypatch, checker)
    checker.check_answer(_thinking_answer(30, LONG), data, WHO)
    # Each string once, then the answer text a bounded number of times, not once per thought.
    assert sum(LONG in s for s in seen) <= 3, len(seen)


def test_split_secret_across_last_thought_and_text_is_still_caught(setup) -> None:  # noqa: F811
    secret = fake_aws_key()
    checker = setup()
    data = _request(checker, _chat("hi"))
    view = {
        "type": "message",
        "role": "assistant",
        "model": "claude",
        "content": [
            {"type": "thinking", "thinking": "ok", "signature": "c2ln"},
            {"type": "thinking", "thinking": f"key {secret[:8]}", "signature": "c2ln"},
            {"type": "text", "text": f"{secret[8:]} done"},
        ],
        "stop_reason": "end_turn",
    }
    _blocked("output_blocked", checker.check_answer, view, data, WHO)


def test_cancelled_answer_check_stops_between_joined_scans(setup, monkeypatch) -> None:  # noqa: F811
    checker = setup()
    data = _request(checker, _chat("hi"))
    view = _thinking_answer(30, LONG)
    stop = threading.Event()
    ctx = contextvars.copy_context()
    ctx.run(CANCEL.set, stop)
    seen = _counting(monkeypatch, checker)
    after: list[str] = []
    guard = checker.config.output_guard
    counted = type(guard).process

    def process(self, text: str):
        if stop.is_set():
            after.append(text)
        elif LONG in text and text != LONG:  # the first joined scan: the hook gave up
            stop.set()
        return counted(self, text)

    monkeypatch.setattr(type(guard), "process", process)
    with pytest.raises(Cancelled):
        ctx.run(checker.check_answer, view, data, WHO)
    assert len(after) <= 1, len(after)
    assert seen


def test_split_secret_across_a_summary_and_the_output_text_is_caught(setup) -> None:  # noqa: F811
    """A client may show the summaries only: a summary's tail and the output text's head are
    read as one even with reasoning text between them in the item."""
    secret = fake_aws_key()
    checker = setup()
    data = _request(checker, _data(input="hi"), "aresponses")
    view = {
        "id": "resp_1",
        "object": "response",
        "status": "completed",
        "model": "gpt-test",
        "output": [
            {
                "id": "rs_1",
                "type": "reasoning",
                "summary": [{"type": "summary_text", "text": f"key {secret[:8]}"}],
                "content": [{"type": "reasoning_text", "text": "thinking it over"}],
            },
            {
                "id": "msg_1",
                "type": "message",
                "role": "assistant",
                "status": "completed",
                "content": [
                    {"type": "output_text", "text": f"{secret[8:]} done", "annotations": []}
                ],
            },
        ],
    }
    _blocked("output_blocked", checker.check_answer, view, data, WHO)
