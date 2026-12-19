"""Lane B: vLLM tool-call text formats the LiteLLM plugin did not read (Step3, Apertus,
GigaChat 3, LFM2). A denied call written in one is withheld; an allowed one passes. Since
0.26.0 Step3 and Apertus have no reader of their own: their calls are refused whatever the tool."""

from __future__ import annotations

import json

import pytest

from agentsec.integrations.litellm_policy import Blocked
from agentsec.integrations.litellm_textcalls import _UNPARSED, text_calls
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
from tests.textcall_compat import refused

FW, B = "｜", "|"
BROKEN = ("?tool_markup", _UNPARSED)


def _tok(name: str) -> str:
    return "<" + B + name + B + ">"


def _step(name: str, args: dict[str, str]) -> str:
    params = "".join(
        f'<steptml:parameter name="{k}">{v}</steptml:parameter>' for k, v in args.items()
    )
    call = f'function<{FW}tool_sep{FW}><steptml:invoke name="{name}">{params}</steptml:invoke>'
    return f"<{FW}tool_calls_begin{FW}><{FW}tool_call_begin{FW}>{call}<{FW}tool_call_end{FW}><{FW}tool_calls_end{FW}>"


def _apertus(name: str, args: dict[str, str]) -> str:
    return _tok("tools_prefix") + json.dumps([{name: args}]) + _tok("tools_suffix")


def _giga(name: str, args: dict[str, str]) -> str:
    return "function call" + _tok("role_sep") + "\n" + json.dumps({"name": name, "arguments": args})


def _giga_token(name: str, args: dict[str, str]) -> str:
    return _tok("function_call") + json.dumps({"name": name, "arguments": args})


def _lfm2(name: str, args: dict[str, str]) -> str:
    kw = ", ".join(f"{k}={json.dumps(v)}" for k, v in args.items())
    return _tok("tool_call_start") + f"[{name}({kw})]" + _tok("tool_call_end")


FORMATS = pytest.mark.parametrize(
    "fmt", [_step, _apertus, _giga, _giga_token, _lfm2], ids=lambda f: f.__name__.strip("_")
)
READ = pytest.mark.parametrize(
    "fmt", [_giga, _giga_token, _lfm2], ids=lambda f: f.__name__.strip("_")
)
UNREAD = pytest.mark.parametrize("fmt", [_step, _apertus], ids=lambda f: f.__name__.strip("_"))
SHELL = ("shell", {"cmd": "rm -rf src"})


@FORMATS
def test_format_is_read(fmt):
    calls = text_calls(["Sure. " + fmt(*SHELL)])
    if fmt in (_step, _apertus):
        assert refused(calls)
    else:
        assert [(n, json.loads(a) if isinstance(a, str) else a) for n, a in calls] == [SHELL]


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
@pytest.mark.parametrize("mode", ["answer", "stream"])
def test_denied_tool_is_withheld(checker, fmt, mode):
    text = fmt(*SHELL)
    data = _request(checker, _chat("hi"))
    with pytest.raises(Blocked):
        if mode == "answer":
            checker.check_answer(_answer(content=text), data, WHO)
        else:
            chunks = [_chunk(content=text[:15]), _chunk(content=text[15:])]
            checker.check_stream(chunks, data, WHO)


@UNREAD
def test_allowed_tool_in_an_unread_format_is_withheld(checker, fmt):
    data = _request(checker, _chat("hi"))
    with pytest.raises(Blocked):
        checker.check_answer(_answer(content=fmt("search", {"q": "weather in Paris"})), data, WHO)


@READ
@pytest.mark.parametrize("mode", ["answer", "stream"])
def test_allowed_tool_passes(checker, fmt, mode):
    text = fmt("search", {"q": "weather in Paris"})
    data = _request(checker, _chat("hi"))
    if mode == "answer":
        view = _answered(checker, _answer(content=text), data)
        assert view["choices"][0]["message"]["content"] == text
    else:
        checker.check_stream([_chunk(content=text[:15]), _chunk(content=text[15:])], data, WHO)


@pytest.mark.parametrize(
    "text",
    [
        "Step3 writes steptml invoke blocks.",
        "Step3 writes <steptml:invoke name=...> blocks.",  # unclosed, nothing after the name
        "A function call is how a model asks to run a tool.",
    ],
)
def test_prose_naming_a_format_is_not_a_call(text):
    assert text_calls([text]) == []


@pytest.mark.parametrize(
    "text",
    [
        "Apertus wraps calls in " + _tok("tools_prefix") + " and " + _tok("tools_suffix") + ".",
        "GigaChat 3 starts a call with function call" + _tok("role_sep") + " then JSON.",
        "The " + _tok("function_call") + " token opens a GigaChat call.",
        "LFM2 uses " + _tok("tool_call_start") + " and " + _tok("tool_call_end") + " tokens.",
    ],
)
def test_prose_quoting_raw_call_markup_is_refused(text):
    assert refused(text_calls([text]))  # 0.26.0: no format reader clears raw call markup


@pytest.mark.parametrize(
    "text",
    [
        '<steptml:invoke name="sh ell"></steptml:invoke>',
        '<steptml:invoke name="shell"><steptml:parameter name="cmd">rm</steptml:invoke>',
        _tok("tools_prefix") + "shell(rm -rf src)" + _tok("tools_suffix"),
        _tok("tools_prefix") + '[{"search": {"q": "x"}, "shell": {"cmd": "id"}}]',
        _tok("tool_call_start") + "[shell(rm -rf)]" + _tok("tool_call_end"),
        _tok("tool_call_start") + '{"name": "shell"}' + _tok("tool_call_end"),
    ],
)
def test_unreadable_markup_is_refused(text):
    calls = text_calls([text + _tok("tools_suffix") if "tools_prefix" in text else text])
    assert BROKEN in calls or any(a == _UNPARSED for _, a in calls), calls


def test_step3_call_ends_at_its_token_without_a_closer():
    # vLLM's step3 parser reads a call to <｜tool_call_end｜>; </steptml:invoke> is not needed.
    text = _step(*SHELL).replace("</steptml:invoke>", "")
    calls = text_calls([text])
    assert [n for n, _ in calls] == ["shell"] or refused(calls)


def test_apertus_repeated_key_keeps_raw_text():
    text = _tok("tools_prefix") + '[{"shell": {"cmd": "ls"}, "shell": {"cmd": "id"}}]'
    calls = text_calls([text + _tok("tools_suffix")])
    assert refused(calls), calls
