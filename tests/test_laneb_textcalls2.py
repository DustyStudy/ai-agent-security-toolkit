"""Lane B pass 2: text tool calls vLLM runs that the LiteLLM plugin did not see (xLAM after
</think>, LFM2 and Apertus cut off, Step3 parameters past </steptml:invoke>). A denied call is
withheld, an allowed one passes, prose is not refused."""

from __future__ import annotations

import json

import pytest

from agentsec.integrations.litellm_policy import Blocked
from agentsec.integrations.litellm_textcalls import text_calls
from tests.test_litellm_policy import (
    POLICY,
    WHO,
    Checker,
    PluginConfig,
    _answer,
    _answered,
    _chat,
    _request,
)
from tests.test_secfix_r32_litellm_policy import _chunk

F = "`" * 3


def _tok(name: str) -> str:
    return "<|" + name + "|>"


def _xlam_odd(name: str, args: dict) -> str:
    call = json.dumps([{"name": name, "arguments": args}])
    return f"<think>use {F} here</think>Sure.\n{F}\n{call}\n{F}"


def _xlam_json_in_think(name: str, args: dict) -> str:
    call = json.dumps([{"name": name, "arguments": args}])
    return f"<think>{F}json\n[1]\n{F}</think>ok\n{F}\n{call}\n{F}"


FORMATS = pytest.mark.parametrize(
    "fmt", [_xlam_odd, _xlam_json_in_think], ids=lambda f: f.__name__.strip("_")
)
SHELL = ("shell", {"cmd": "rm -rf src"})
TOOLS = [
    {"type": "function", "function": {"name": n, "parameters": {}}} for n in ("shell", "search")
]


@pytest.fixture
def checker(tmp_path):
    (tmp_path / "policy.yaml").write_text(POLICY, encoding="utf-8")
    params = {
        "agentsec_policy": str(tmp_path / "policy.yaml"),
        "agentsec_audit_log": str(tmp_path / "audit.jsonl"),
        "agentsec_single_worker": True,
    }
    return Checker(PluginConfig.from_params(params))


@FORMATS
def test_call_is_read(fmt):
    assert "shell" in [n for n, _ in text_calls([fmt(*SHELL)])]
    assert "shell" in [n for n, _ in text_calls([fmt(*SHELL)], known={"shell"}, declared=True)]


@FORMATS
@pytest.mark.parametrize("mode", ["answer", "stream"])
def test_denied_tool_is_withheld(checker, fmt, mode):
    text = fmt(*SHELL)
    data = _request(checker, _chat("hi", tools=TOOLS))
    with pytest.raises(Blocked):
        if mode == "answer":
            checker.check_answer(_answer(content=text), data, WHO)
        else:
            checker.check_stream([_chunk(content=text[:15]), _chunk(content=text[15:])], data, WHO)


@FORMATS
@pytest.mark.parametrize("mode", ["answer", "stream"])
def test_allowed_tool_passes(checker, fmt, mode):
    text = fmt("search", {"q": "weather in Paris"})
    data = _request(checker, _chat("hi", tools=TOOLS))
    if mode == "answer":
        view = _answered(checker, _answer(content=text), data)
        assert view["choices"][0]["message"]["content"] == text
    else:
        checker.check_stream([_chunk(content=text[:15]), _chunk(content=text[15:])], data, WHO)


@pytest.mark.parametrize(
    "text",
    [
        f"<think>a {F} b</think>Here is code:\n{F}python\nprint(1)\n{F}",
        "<think>plan</think>The answer is 42.",
        "LFM2 uses " + _tok("tool_call_start") + " and " + _tok("tool_call_end") + " tokens.",
        "Apertus wraps calls in " + _tok("tools_prefix") + " tokens.",
    ],
)
def test_prose_is_not_a_call(text):
    assert text_calls([text]) == []
