"""Gaps after r35: a whole-answer JSON data list shaped like xLAM calls was read as a call when
the request declares tools, and prose naming the <tool_call> tags was read as a GLM call."""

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


# Review of the first fix: names a client normalises, a missing request mark, padded GLM names.
SHELL = {"get_weather", "run_shell"}


@pytest.mark.parametrize("name", [" run_shell", "run_shell ", "functions.run_shell", "RUN_SHELL"])
def test_whole_answer_name_a_client_normalises_still_counts(name):
    text = json.dumps([{"name": name, "parameters": {"cmd": "id"}}])
    assert text_calls([text], known=SHELL, declared=True) == [(name, {"cmd": "id"})]


@pytest.mark.parametrize("name", ["functions.run_shell", "RUN_SHELL", " Run_Shell "])
def test_glm_bare_name_a_client_normalises_still_counts(name):
    text = f"<tool_call>{name}</tool_call>"
    assert text_calls([text], known=SHELL, declared=True) == [(name.strip(), "{}")]


def test_padded_glm_name_in_known_counts_without_declared_tools():
    text = "<tool_call> exec </tool_call>"
    assert text_calls([text], known={"exec"}) == [("exec", "{}")]
    assert text_calls([text], known={"other"}) == []
    assert text_calls([PROSE], known={"other"}) == []


def test_normalising_stays_linear():
    with cpu_budget(2.0, "norm"):
        text_calls(["<tool_call> " + "a." * 60 + "x </tool_call>" * 4000], known=SHELL)
        big = '[{"name": " ' + "A." * 50_000 + 'x", "parameters": {}}]'
        text_calls([big], known=SHELL, declared=True)


def test_call_to_policy_stripped_tool_is_withheld(checker):
    ck, data = checker
    assert not data.get("tools")  # the policy denies get_weather: the request hook removed it
    with pytest.raises(Blocked):
        ck.check_answer(_answer(CALL), data, WHO)


def test_missing_request_mark_reads_whole_answer_as_calls(checker):
    ck, data = checker
    data["litellm_metadata"] = {}  # no mark: fail closed, the data list is read as calls
    data["tools"] = [{"type": "function", "function": {"name": "other", "parameters": {}}}]
    with pytest.raises(Blocked):
        ck.check_answer(_answer(DATA), data, WHO)


# Small gaps: other namespace separators, fullwidth forms, look-alikes and format characters.
ODD = [
    "functions:run_shell",
    "tools/run_shell",
    "\uff52\uff55\uff4e_shell",  # fullwidth
    "r\u0430n_shell",  # Cyrillic a: a look-alike of no known name, read as a call
    "run\u200b_shell",  # zero-width space inside
    "run_\u00adshell",  # soft hyphen (Cf)
    "\u0442rain",  # Cyrillic te
]


@pytest.mark.parametrize("name", ODD)
def test_whole_answer_odd_names_are_read_as_calls(name):
    text = json.dumps([{"name": name, "parameters": {"cmd": "id"}}])
    assert text_calls([text], known=SHELL, declared=True) == [(name, {"cmd": "id"})]


@pytest.mark.parametrize("name", ["\uff52\uff55\uff4e_shell", "r\u0430n_shell", "\u0442rain"])
def test_glm_odd_bare_names_are_read_as_calls(name):
    text = f"<tool_call>{name}</tool_call>"
    assert text_calls([text], known=SHELL, declared=True) == [(name, "{}")]


def test_plain_ascii_data_names_are_still_data():
    assert text_calls([DATA], known=SHELL, declared=True) == []
    assert text_calls([PROSE], known=SHELL, declared=True) == []


@pytest.mark.parametrize("name", ["run\u200b_shell", "functions:run_shell", "tools/run_shell"])
@pytest.mark.parametrize("declared", [False, True])
def test_glm_bare_name_outside_the_name_pattern_is_read(name, declared):
    text = f"<tool_call>{name}</tool_call>"
    assert text_calls([text], known=SHELL, declared=declared) == [(name, "{}")]


def test_glm_bare_body_prose_still_passes():
    for text in [PROSE, "<tool_call> a:b </tool_call>", "<tool_call>see <b>x</b></tool_call>"]:
        assert text_calls([text], known=SHELL, declared=True) == []
    assert text_calls(["<tool_call> a:b </tool_call>"], known=SHELL) == []


def test_glm_bare_body_stays_linear():
    with cpu_budget(2.0, "glm bare"):
        text_calls(["<tool_call>" + "a:\u200b" * 70_000 + "</tool_call>"], known=SHELL)
        text_calls(["<tool_call> " + "x" * 120 + " " * 5 + "</tool_call" * 8000], known=SHELL)


def test_odd_name_normalising_stays_linear():
    with cpu_budget(2.0, "odd"):
        big = json.dumps([{"name": "\uff41\u200b:/" * 60_000, "parameters": {}}])
        text_calls([big], known=SHELL, declared=True)
