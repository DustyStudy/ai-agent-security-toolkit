"""R32: a secret split between a chat message's content and its refusal, audio transcript,
thinking string or reasoning_details (or a Responses refusal part and output_text) passed
output DLP, streamed or not."""

from __future__ import annotations

from typing import Any

import pytest

from agentsec.integrations.litellm_policy import (
    Blocked,
    Checker,
    PluginConfig,
    apply_edits,
    identity,
    remember,
)

WHO = identity(user_id="alice", team_id="team-a", api_key="ab" * 32)
DLP = """
categories:
  credentials: {upstream: redact, output: redact}
  nhi: {upstream: redact, output: redact}
"""
GH = "ghp_" + "1234567890abcdefghij" + "ABCDEFGHIJ123456"
A, B = GH[:10], GH[10:]


def _checker(tmp_path, request: dict[str, Any], call_type: str) -> tuple[Checker, dict[str, Any]]:
    (tmp_path / "policy.yaml").write_text("version: 1\ntools: {}\n", encoding="utf-8")
    (tmp_path / "dlp.yaml").write_text(DLP, encoding="utf-8")
    ck = Checker(
        PluginConfig.from_params(
            {
                "agentsec_policy": str(tmp_path / "policy.yaml"),
                "agentsec_audit_log": str(tmp_path / "audit.jsonl"),
                "agentsec_single_worker": True,
                "agentsec_dlp": str(tmp_path / "dlp.yaml"),
            }
        )
    )
    data: dict[str, Any] = {
        "model": "gpt-test",
        "litellm_call_id": "call-1",
        "litellm_metadata": {},
        **request,
    }
    edits, mark = ck.check_request(data, call_type, WHO)
    apply_edits(data, edits)
    remember(data, mark)
    return ck, data


@pytest.fixture
def chat(tmp_path):
    return _checker(tmp_path, {"messages": [{"role": "user", "content": "hi"}]}, "acompletion")


@pytest.fixture
def chat_tools(tmp_path):
    # Offers the tools the written calls name: since 0.22.0 a whole-answer JSON or pythonic
    # call to a name no request, policy or system text knows is data, not a call.
    names = ("shell", "search", "delete_repo", "f")
    tools = [{"type": "function", "function": {"name": n, "parameters": {}}} for n in names]
    messages = [{"role": "user", "content": "hi"}]
    return _checker(tmp_path, {"messages": messages, "tools": tools}, "acompletion")


@pytest.fixture
def responses(tmp_path):
    return _checker(tmp_path, {"input": "hi"}, "aresponses")


def _answer(**message: Any) -> dict[str, Any]:
    return {
        "id": "x",
        "object": "chat.completion",
        "choices": [
            {"index": 0, "finish_reason": "stop", "message": {"role": "assistant", **message}}
        ],
    }


def _chunk(**delta: Any) -> dict[str, Any]:
    return {"id": "c", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": delta}]}


SPLITS = {
    "content+refusal": ({"content": A}, {"refusal": B}),
    "reasoning+refusal": ({"reasoning_content": A}, {"refusal": B}),
    "content+audio": ({"content": A}, {"audio": {"id": "a", "transcript": B}}),
    "reasoning_details": (
        {"reasoning_details": [{"type": "reasoning.text", "text": A}]},
        {"content": B},
    ),
    "reasoning_details_summary": (
        {"reasoning_details": [{"type": "reasoning.summary", "summary": A}]},
        {"content": B},
    ),
    "thinking": ({"thinking": A}, {"content": B}),
}


@pytest.mark.parametrize(("first", "second"), SPLITS.values(), ids=list(SPLITS))
def test_split_secret_is_caught(chat, first, second):
    ck, data = chat
    with pytest.raises(Blocked):
        ck.check_answer(_answer(**first, **second), data, WHO)
    with pytest.raises(Blocked):
        ck.check_stream([_chunk(**first), _chunk(**second)], data, WHO)


def test_reasoning_details_items_are_joined_in_order(chat):
    ck, data = chat
    details = [{"type": "reasoning.text", "text": A}, {"type": "reasoning.text", "text": B}]
    with pytest.raises(Blocked):
        ck.check_answer(_answer(reasoning_details=details, content="ok"), data, WHO)


def _message(*parts: dict[str, Any]) -> dict[str, Any]:
    return {"type": "message", "id": "m", "role": "assistant", "content": list(parts)}


def _text(t: str) -> dict[str, Any]:
    return {"type": "output_text", "text": t, "annotations": []}


@pytest.mark.parametrize(
    "output",
    [
        [_message({"type": "refusal", "refusal": A}, _text(B))],
        [_message(_text(A)), _message({"type": "refusal", "refusal": B})],
    ],
)
def test_responses_refusal_part_joins_text(responses, output):
    ck, data = responses
    answer = {"id": "r", "object": "response", "status": "completed", "output": output}
    with pytest.raises(Blocked):
        ck.check_answer(answer, data, WHO)


def test_responses_stream_refusal_and_text_is_caught(responses):
    ck, data = responses
    resp = {"id": "r", "object": "response", "status": "in_progress", "output": []}
    item = {"type": "message", "id": "m", "role": "assistant", "status": "in_progress"}
    done = {**item, "status": "completed", "content": [{"type": "refusal", "refusal": A}, _text(B)]}
    common = {"output_index": 0, "item_id": "m"}
    events = [
        {"type": "response.created", "sequence_number": 0, "response": resp},
        {"type": "response.output_item.added", "sequence_number": 1, "output_index": 0,
         "item": {**item, "content": []}},
        {"type": "response.content_part.added", "sequence_number": 2, **common,
         "content_index": 0, "part": {"type": "refusal", "refusal": ""}},
        {"type": "response.refusal.delta", "sequence_number": 3, **common, "content_index": 0,
         "delta": A},
        {"type": "response.content_part.added", "sequence_number": 4, **common,
         "content_index": 1, "part": _text("")},
        {"type": "response.output_text.delta", "sequence_number": 5, **common,
         "content_index": 1, "delta": B},
        {"type": "response.completed", "sequence_number": 6,
         "response": {**resp, "status": "completed", "output": [done]}},
    ]  # fmt: skip
    with pytest.raises(Blocked):
        ck.check_stream(events, data, WHO)


def test_unsplit_benign_fields_pass(chat):
    ck, data = chat
    ck.check_answer(
        _answer(
            content="hello", refusal="no", thinking="hmm", audio={"id": "a", "transcript": "hi"}
        ),
        data,
        WHO,
    )


def test_markdown_link_named_like_a_call_is_delivered(chat):
    # r32 review: "[print()](url)" is a link, not a pythonic call list.
    ck, data = chat
    ck.check_answer(_answer(content="[print()](https://docs.python.org/3/)"), data, WHO)
