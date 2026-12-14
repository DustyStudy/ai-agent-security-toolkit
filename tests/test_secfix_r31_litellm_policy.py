"""R31: a chat message's thinking_blocks were not checked joined with its content, so a secret
split between them passed output DLP (streamed or not)."""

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


@pytest.fixture
def checker(tmp_path):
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
        "messages": [{"role": "user", "content": "hi"}],
    }
    edits, mark = ck.check_request(data, "acompletion", WHO)
    apply_edits(data, edits)
    remember(data, mark)
    return ck, data


def _blocks(*texts: str, signed: bool = False) -> list[dict[str, Any]]:
    return [
        {"type": "thinking", "thinking": t, **({"signature": "s"} if signed else {})} for t in texts
    ]


def _view(msg: dict[str, Any]) -> dict[str, Any]:
    message = {"role": "assistant", **msg}
    return {"id": "x", "object": "chat.completion", "choices": [{"index": 0, "message": message}]}


@pytest.mark.parametrize(
    "msg",
    [
        {"thinking_blocks": _blocks(A), "content": B},
        {"thinking_blocks": _blocks(A, signed=True), "content": B},
        {"thinking_blocks": _blocks(A[:5], A[5:]), "content": B},
        {"thinking_blocks": _blocks("ok ", A), "content": B},
    ],
)
def test_secret_split_between_thinking_blocks_and_content_is_caught(checker, msg):
    ck, data = checker
    view = _view(msg)
    with pytest.raises(Blocked):
        apply_edits(view, ck.check_answer(view, data, WHO))


def test_streamed_split_between_thinking_blocks_and_content_is_caught(checker):
    ck, data = checker

    def chunk(delta: dict[str, Any]) -> dict[str, Any]:
        choice = {"index": 0, "delta": delta}
        return {"id": "c", "object": "chat.completion.chunk", "choices": [choice]}

    with pytest.raises(Blocked):
        ck.check_stream([chunk({"thinking_blocks": _blocks(A)}), chunk({"content": B})], data, WHO)


def test_unrelated_thinking_and_content_pass(checker):
    ck, data = checker
    view = _view({"thinking_blocks": _blocks("Let me think."), "content": "Hello."})
    apply_edits(view, ck.check_answer(view, data, WHO))
    assert view["choices"][0]["message"]["content"] == "Hello."
