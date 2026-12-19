"""Lane B pass 2: text tool calls vLLM runs that the LiteLLM plugin did not see (xLAM after
</think>, LFM2 and Apertus cut off, Step3 parameters past </steptml:invoke>). A denied call is
withheld, an allowed one passes, prose is not refused."""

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

F = "`" * 3


def _tok(name: str) -> str:
    return "<|" + name + "|>"


def _xlam_odd(name: str, args: dict) -> str:
    call = json.dumps([{"name": name, "arguments": args}])
    return f"<think>use {F} here</think>Sure.\n{F}\n{call}\n{F}"


def _xlam_json_in_think(name: str, args: dict) -> str:
    call = json.dumps([{"name": name, "arguments": args}])
    return f"<think>{F}json\n[1]\n{F}</think>ok\n{F}\n{call}\n{F}"


def _lfm2_no_end(name: str, args: dict) -> str:
    kw = ", ".join(f"{k}={json.dumps(v)}" for k, v in args.items())
    return "Sure. " + _tok("tool_call_start") + f"[{name}({kw})]\n"


def _apertus_no_suffix(name: str, args: dict) -> str:
    return "Ok " + _tok("tools_prefix") + json.dumps([{name: args}])


def _apertus_cut(name: str, args: dict) -> str:
    return "Ok " + _tok("tools_prefix") + json.dumps([{name: args}])[:-1]


def _apertus_trailing(name: str, args: dict) -> str:
    return _tok("tools_prefix") + json.dumps([{name: args}]) + " junk" + _tok("tools_suffix")


FORMATS = pytest.mark.parametrize(
    "fmt",
    [
        _xlam_odd,
        _xlam_json_in_think,
        _lfm2_no_end,
        _apertus_no_suffix,
        _apertus_cut,
        _apertus_trailing,
    ],
    ids=lambda f: f.__name__.strip("_"),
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
    want = "?tool_markup" if fmt is _apertus_cut else "shell"  # cut JSON: refused, not read
    for calls in (
        text_calls([fmt(*SHELL)]),
        text_calls([fmt(*SHELL)], known={"shell"}, declared=True),
    ):
        assert want in [n for n, _ in calls] or refused(calls)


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


ALLOWED = pytest.mark.parametrize(
    "fmt",
    [_xlam_odd, _xlam_json_in_think, _lfm2_no_end],
    ids=lambda f: f.__name__.strip("_"),
)
# Apertus has no reader since 0.26.0: its calls are refused whatever the tool.
UNREAD = pytest.mark.parametrize(
    "fmt", [_apertus_no_suffix, _apertus_trailing], ids=lambda f: f.__name__.strip("_")
)


@ALLOWED
@pytest.mark.parametrize("mode", ["answer", "stream"])
def test_allowed_tool_passes(checker, fmt, mode):
    text = fmt("search", {"q": "weather in Paris"})
    data = _request(checker, _chat("hi", tools=TOOLS))
    if mode == "answer":
        view = _answered(checker, _answer(content=text), data)
        assert view["choices"][0]["message"]["content"] == text
    else:
        checker.check_stream([_chunk(content=text[:15]), _chunk(content=text[15:])], data, WHO)


@UNREAD
@pytest.mark.parametrize("mode", ["answer", "stream"])
def test_allowed_tool_in_an_unread_format_is_withheld(checker, fmt, mode):
    text = fmt("search", {"q": "weather in Paris"})
    data = _request(checker, _chat("hi", tools=TOOLS))
    with pytest.raises(Blocked):
        if mode == "answer":
            checker.check_answer(_answer(content=text), data, WHO)
        else:
            checker.check_stream([_chunk(content=text[:15]), _chunk(content=text[15:])], data, WHO)


@pytest.mark.parametrize(
    "text",
    [
        f"<think>a {F} b</think>Here is code:\n{F}python\nprint(1)\n{F}",
        "<think>plan</think>The answer is 42.",
    ],
)
def test_prose_is_not_a_call(text):
    assert text_calls([text]) == []


@pytest.mark.parametrize(
    "text",
    [
        "LFM2 uses " + _tok("tool_call_start") + " and " + _tok("tool_call_end") + " tokens.",
        "Apertus wraps calls in " + _tok("tools_prefix") + " tokens.",
    ],
)
def test_prose_quoting_a_raw_special_token_is_refused(text):
    assert refused(text_calls([text]))  # 0.26.0: no format reader clears a raw special token


def test_cut_apertus_call_is_refused():
    calls = text_calls([_apertus_cut("search", {"q": "x"})])
    assert ("?tool_markup", _UNPARSED) in calls, calls


def test_apertus_suffix_inside_a_string_is_refused():
    text = _tok("tools_prefix") + json.dumps([{"search": {"q": "a" + _tok("tools_suffix")}}])
    assert ("?tool_markup", _UNPARSED) in text_calls([text + _tok("tools_suffix")])


def test_lfm2_no_end_token_needs_a_closed_list():
    # vLLM runs it only when the rest of the text is "[...]": a cut-off list is not run.
    cut = text_calls([_tok("tool_call_start") + '[shell(cmd="id"'])
    assert cut == [] or refused(cut)  # never read as a call
    calls = text_calls([_tok("tool_call_start") + "[shell(rm -rf)]"])
    assert calls and all(a == _UNPARSED for _, a in calls), calls


def _step3(inner: str) -> str:
    fw = "\uff5c"
    return (
        f"<{fw}tool_calls_begin{fw}><{fw}tool_call_begin{fw}>function<{fw}tool_sep{fw}>"
        f"{inner}<{fw}tool_call_end{fw}><{fw}tool_calls_end{fw}>"
    )


def _param(name: str, value: str) -> str:
    return f'<steptml:parameter name="{name}">{value}</steptml:parameter>'


INVOKE = '<steptml:invoke name="search">' + _param("q", "ok") + "</steptml:invoke>"
STEP3_SMUGGLED = {
    # vLLM's step3 parser reads parameters up to <｜tool_call_end｜>, the last value winning.
    "after_invoke": _step3(INVOKE + _param("q", "x" * 500)),
    "before_invoke": _step3(_param("q", "x" * 500) + INVOKE),
}


@pytest.mark.parametrize("key", STEP3_SMUGGLED)
@pytest.mark.parametrize("mode", ["answer", "stream"])
def test_step3_parameter_outside_invoke_is_refused(checker, key, mode):
    text = STEP3_SMUGGLED[key]
    data = _request(checker, _chat("hi", tools=TOOLS))
    with pytest.raises(Blocked):
        if mode == "answer":
            checker.check_answer(_answer(content=text), data, WHO)
        else:
            checker.check_stream([_chunk(content=text[:15]), _chunk(content=text[15:])], data, WHO)


def test_step3_parameter_after_invoke_is_read():
    # Step3 has no reader since 0.26.0: refused.
    assert refused(text_calls([_step3(INVOKE + _param("cmd", "id"))]))


def test_step3_allowed_call_is_withheld(checker):
    text = _step3(INVOKE)
    data = _request(checker, _chat("hi", tools=TOOLS))
    with pytest.raises(Blocked):
        checker.check_answer(_answer(content=text), data, WHO)


GIGA = {
    # vLLM's gigachat3 parser reads json.loads(strict=False): raw control characters in strings
    # (read so, with their arguments).
    "raw_newline": '{"name": "shell", "arguments": {"cmd": "rm\n-rf /"}}',
    "escaped_name": '{"name": "sh\\u0065ll", "arguments": {"cmd": "a\nb"}}',
}


@pytest.mark.parametrize("key", GIGA)
@pytest.mark.parametrize("head", ["function call" + _tok("role_sep") + "\n", _tok("function_call")])
@pytest.mark.parametrize("fenced", [False, True])
def test_gigachat_lenient_json_is_refused(checker, key, head, fenced):
    text = head + GIGA[key]
    text = f"Example:\n{F}\n{text}\n{F}" if fenced else text
    assert all(n == "shell" for n, _ in text_calls([text], known={"shell"}, declared=True))
    assert text_calls([text], known={"shell", "search"}, declared=True)
    data = _request(checker, _chat("hi", tools=TOOLS))
    with pytest.raises(Blocked):
        checker.check_answer(_answer(content=text), data, WHO)
