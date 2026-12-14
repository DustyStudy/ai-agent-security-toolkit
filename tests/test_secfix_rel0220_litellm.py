"""0.22.0 release review: JSON data answers to a request that offers no tools, and bracketed
prose read as a pythonic call list, were withheld as tool calls."""

from __future__ import annotations

import json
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
from agentsec.integrations.litellm_textcalls import text_calls
from tests.timing import cpu_budget

WHO = identity(user_id="alice", team_id="team-a", api_key="ab" * 32)
POLICY = "version: 1\ntools:\n  run_shell: {allow: true}\n"

PEOPLE = json.dumps(
    [{"name": "Alice", "parameters": {"age": 30}}, {"name": "Bob", "parameters": {"age": 41}}]
)
TRAIN = '[{"name": "train", "arguments": {"epochs": 3}}]'
SKU = 'Here is the data:\n```json\n[{"name": "sku-1", "parameters": {"qty": 2}}]\n```'
DATA = [PEOPLE, TRAIN, f"<think>ok</think>\n{TRAIN}", SKU]
PROSE = [
    "[Smith (2020)] found that sleep improves memory, while [Jones 2019] disagreed.",
    "[len(items)] is the count you want.",
    "[print('hello')] is a list containing None.",
]


def _checker(tmp_path, tools: list[dict[str, Any]] | None) -> tuple[Checker, dict[str, Any]]:
    (tmp_path / "policy.yaml").write_text(POLICY, encoding="utf-8")
    ck = Checker(
        PluginConfig.from_params(
            {
                "agentsec_policy": str(tmp_path / "policy.yaml"),
                "agentsec_audit_log": str(tmp_path / "audit.jsonl"),
                "agentsec_single_worker": True,
            }
        )
    )
    data: dict[str, Any] = {
        "model": "gpt-test",
        "litellm_call_id": "call-1",
        "litellm_metadata": {},
        "messages": [{"role": "user", "content": "hi"}],
    }
    if tools is not None:
        data["tools"] = tools
    edits, mark = ck.check_request(data, "acompletion", WHO)
    apply_edits(data, edits)
    remember(data, mark)
    return ck, data


def _answer(content: str) -> dict[str, Any]:
    message = {"role": "assistant", "content": content}
    return {
        "id": "x",
        "object": "chat.completion",
        "choices": [{"index": 0, "finish_reason": "stop", "message": message}],
    }


SHELL = {"type": "function", "function": {"name": "run_shell", "parameters": {}}}


@pytest.mark.parametrize("text", DATA + PROSE)
@pytest.mark.parametrize("tools", [None, [SHELL]], ids=["no-tools", "tools"])
def test_data_and_bracketed_prose_pass(tmp_path, text, tools):
    ck, data = _checker(tmp_path, tools)
    ck.check_answer(_answer(text), data, WHO)


@pytest.mark.parametrize(
    "text",
    [
        '[{"name": "run_shell", "parameters": {"cmd": "id"}}]',
        '[run_shell(cmd="id")]',
        "[run_shell('id')]",
        "[Smith (2020)] then run_shell('id')",
    ],
)
@pytest.mark.parametrize("tools", [None, [SHELL]], ids=["no-tools", "tools"])
def test_calls_to_known_names_are_still_checked(tmp_path, text, tools):
    # run_shell is allowed by name, but every call is still checked; an unreadable one is denied
    ck, data = _checker(tmp_path, tools)
    calls = text_calls([text], known={"run_shell"}, declared=True)
    assert calls, text
    if any(a == "<unparsed>" for _, a in calls):
        with pytest.raises(Blocked):
            ck.check_answer(_answer(text), data, WHO)


def test_without_the_mark_data_is_still_read_as_calls(tmp_path):
    ck, data = _checker(tmp_path, None)
    data["litellm_metadata"] = {}
    with pytest.raises(Blocked):
        ck.check_answer(_answer(TRAIN), data, WHO)
    with pytest.raises(Blocked):
        ck.check_answer(_answer(PROSE[1]), data, WHO)


def test_pythonic_known_filter_unit():
    known = {"run_shell"}
    for text in PROSE:
        assert text_calls([text], known=known, declared=True) == []
        assert text_calls([text]) != []  # no filter without known: read as before
    assert text_calls(['[run_shell(cmd="id")]'], known=known, declared=True) == [
        ("run_shell", {"cmd": "id"})
    ]


def test_pythonic_known_filter_stays_linear():
    with cpu_budget(3.0, "pythonic"):
        text_calls(["[Smith (" + "a(" * 100_000 + "]"], known={"run_shell"}, declared=True)


@pytest.mark.parametrize(
    "text",
    [
        '[run_shell(cmd="rm -rf ./src", env={(0, 0): "x"})]',
        '[delete_repo(name="core")]',
        "[f()]",
    ],
)
def test_pythonic_call_with_keyword_arguments_counts_under_any_name(text: str) -> None:
    # Keyword arguments are the call shape vLLM reads; prose in brackets has none.
    assert text_calls([text], known=["get_weather"], declared=True)
