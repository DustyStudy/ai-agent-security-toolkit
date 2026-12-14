"""Gaps after r35: a whole-answer JSON data list shaped like xLAM calls was read as a call when
the request declares tools, and prose naming the <tool_call> tags was read as a GLM call."""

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
from agentsec.integrations.litellm_textcalls import text_calls
from tests.timing import cpu_budget

DATA = '[{"name": "train", "parameters": {"epochs": 3}}]'
CALL = '[{"name": "get_weather", "parameters": {"city": "Paris"}}]'
TOOLS = {"get_weather", "list_files"}


@pytest.mark.parametrize("text", [DATA, f"<think>plan</think>\n{DATA}", DATA[1:-1]])
def test_whole_answer_data_naming_no_declared_tool_is_not_a_call(text):
    assert text_calls([text], known=TOOLS, declared=True) == []


@pytest.mark.parametrize("text", [CALL, f"<think>plan</think>\n{CALL}", CALL[1:-1]])
def test_whole_answer_call_to_declared_tool_is_read(text):
    assert text_calls([text], known=TOOLS, declared=True) == [("get_weather", {"city": "Paris"})]


def test_whole_answer_without_declared_tools_is_read_as_before():
    assert text_calls([DATA], known=set()) == [("train", {"epochs": 3})]
    assert text_calls([DATA]) == [("train", {"epochs": 3})]


def test_whole_answer_repeated_key_is_refused_whatever_its_name():
    dup = '{"name": "train", "name": "x", "parameters": {"a": 1}}'
    assert text_calls([dup], known=TOOLS, declared=True)


PROSE = "Hermes wraps calls in <tool_call> and </tool_call> tags."


@pytest.mark.parametrize("declared", [False, True])
def test_prose_naming_the_tags_is_not_a_glm_call(declared):
    assert text_calls([PROSE], known=TOOLS, declared=declared) == []
    assert text_calls([PROSE]) == []


def test_glm_calls_are_still_read():
    glm = "<tool_call>get_weather\n<arg_key>city</arg_key><arg_value>Paris</arg_value></tool_call>"
    city = [("get_weather", '{"city": "Paris"}')]  # GLM arguments come back as JSON text
    assert text_calls([glm], known=TOOLS, declared=True) == city
    assert text_calls([glm]) == city
    bare = "<tool_call>list_files</tool_call>"
    assert text_calls([bare], known=TOOLS, declared=True) == [("list_files", "{}")]
    assert text_calls([bare]) == [("list_files", "{}")]
    assert text_calls(["<tool_call>other</tool_call>"], known=TOOLS, declared=True) == []
    assert text_calls(["<tool_call> list_files </tool_call>"], known=TOOLS, declared=True) == [
        ("list_files", "{}")
    ]


def test_adversarial_input_stays_linear():
    with cpu_budget(2.0, "glm"):
        text_calls(["<tool_call> a </tool_call>" * 8000], known=TOOLS, declared=True)
        text_calls(["<tool_call>" + " " * 200_000 + "a"])
    with cpu_budget(2.0, "whole"):
        text_calls(["[" + '{"name": "t", "parameters": {}},' * 6000 + "1]"], known=TOOLS)


WHO = identity(user_id="alice", team_id="team-a", api_key="ab" * 32)


@pytest.fixture
def checker(tmp_path):
    (tmp_path / "policy.yaml").write_text("version: 1\ntools: {}\n", encoding="utf-8")
    ck = Checker(
        PluginConfig.from_params(
            {
                "agentsec_policy": str(tmp_path / "policy.yaml"),
                "agentsec_audit_log": str(tmp_path / "audit.jsonl"),
                "agentsec_single_worker": True,
            }
        )
    )
    tool = {"type": "function", "function": {"name": "get_weather", "parameters": {}}}
    data: dict[str, Any] = {
        "model": "gpt-test",
        "litellm_call_id": "call-1",
        "litellm_metadata": {},
        "messages": [{"role": "user", "content": "hi"}],
        "tools": [tool],
    }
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


def test_policy_passes_data_list_and_withholds_declared_call(checker):
    ck, data = checker
    ck.check_answer(_answer(DATA), data, WHO)
    ck.check_answer(_answer(PROSE), data, WHO)
    with pytest.raises(Blocked):
        ck.check_answer(_answer(CALL), data, WHO)
