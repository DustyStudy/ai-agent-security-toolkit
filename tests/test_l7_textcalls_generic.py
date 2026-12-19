"""L7: the generic, fail-closed text tool-call detector that replaced the per-format readers.

``tests/data/textcalls_v0250_calls.jsonl.gz`` holds every input (up to 64 KiB) the 0.25.0 test
suite gave ``text_calls`` where the old per-format readers found a call, with what they found.
None may pass now: each old call is found again, or the answer holds a refusal (unparsed
arguments, which the guard always denies, so the whole answer is withheld)."""

from __future__ import annotations

import gzip
import json
from collections import Counter
from pathlib import Path

import pytest

from agentsec.integrations.litellm_textcalls import _UNPARSED, text_calls

CASES = Path(__file__).parent / "data" / "textcalls_v0250_calls.jsonl.gz"
REFUSED = ("?tool_markup", _UNPARSED)
SHELL = ("shell", {"cmd": "id"})


def _key(call) -> str:
    return json.dumps(call, sort_keys=True, default=str)


def test_no_call_the_old_readers_found_now_passes():
    rows = [json.loads(line) for line in gzip.open(CASES, "rt", encoding="utf-8")]
    assert len(rows) > 700
    passed = []
    for r in rows:
        new = json.loads(
            json.dumps(
                text_calls(r["texts"], known=r["known"], declared=r["declared"]), default=str
            )
        )
        refused = any(args == _UNPARSED for _, args in new)
        missing = Counter(map(_key, r["old"])) - Counter(map(_key, new))
        if missing and not refused:
            passed.append((r["texts"][0][:80], r["old"], new))
    assert passed == []


@pytest.mark.parametrize(
    "text",
    [
        '<tool_call>{"name": "shell", "arguments": {"cmd": "id"}}</tool_call>',
        '{"name": "shell", "parameters": {"cmd": "id"}}',
        '[TOOL_CALLS][{"name": "shell", "arguments": {"cmd": "id"}}]',
        '```json\n{"name": "shell", "arguments": {"cmd": "id"}}\n```',
        '[shell(cmd="id")]',
        '<|tool_call_start|>[shell(cmd="id")]<|tool_call_end|>',
    ],
)
def test_shared_shapes_are_read(text):
    assert text_calls([text]) == [SHELL]


@pytest.mark.parametrize(
    "text",
    [
        "<tool_call>\n<function=shell>\n<parameter=cmd>\nid\n</parameter>\n</function>\n</tool_call>",
        '<minimax:tool_call><invoke name="shell"><parameter name="cmd">id</parameter></invoke>'
        "</minimax:tool_call>",
    ],
)
def test_parameter_tag_xml_is_read(text):
    assert text_calls([text]) == [("shell", '{"cmd": "id"}')]


@pytest.mark.parametrize(
    "text",
    [
        '[TOOL_CALLS]shell[ARGS]{"cmd": "id"}',  # Mistral's name-outside-JSON form
        "<|tool_call_begin|>functions.shell:0<|tool_call_argument_begin|>{}<|tool_call_end|>",
        '<|open|>call tool="shell"<|sep|><|close|>call<|sep|>',
        "<\uff5ctool\u2581call\u2581begin\uff5c>function<\uff5ctool\u2581sep\uff5c>shell\n```json\n{}\n```",
        "to=functions.shell <|constrain|>json<|message|>{}",
        "<tool_call>shell\n<arg_key>cmd</arg_key><arg_value>id</arg_value></tool_call>",
        "<start_function_call>call:shell{cmd:<escape>id<escape>}<end_function_call>",
        # Formats nobody listed: a generic special token, a full-width one, other tags.
        "<|new_tool_invoke|>shell\n{}",
        "<\uff5cnew\u2581tool\u2581begin\uff5c>shell",
        "[TOOL_CALL]shell",
        "<tool_use>shell(cmd)</tool_use>",
    ],
)
def test_call_markup_no_shared_shape_reads_is_refused(text):
    assert REFUSED in text_calls([text]) or all(a == _UNPARSED for _, a in text_calls([text]))
    assert text_calls([text])


@pytest.mark.parametrize(
    "text",
    [
        "<function=shell><parameter=cmd>  id</parameter></function>",  # readers strip differently
        "<function=shell><parameter=cmd>id</parameter>stray</function>",
        "<function=shell><parameter=cmd>id</parameter><parameter=cmd>ls</parameter></function>",
        "<function=shell><parameter=cmd>id</parameter>",  # no closer
        "<function=sh ell><parameter=cmd>id</parameter></function>",
        '<tool_call>{"name": "shell"}</tool_call>',  # no arguments key
    ],
)
def test_odd_xml_or_json_is_unreadable(text):
    calls = text_calls([text])
    assert calls and all(args == _UNPARSED for _, args in calls)


@pytest.mark.parametrize(
    "text",
    [
        "Hermes wraps calls in <tool_call> and </tool_call> tags.",
        "hello world",
        "<tool_call> exec </tool_call>",  # a spaced word, no tools declared
        "see <tool_call>https://x.y/z</tool_call>",
    ],
)
def test_prose_naming_a_tag_is_not_a_call(text):
    assert text_calls([text]) == []


def test_code_examples_need_a_known_name_near_unreadable_markup():
    def found(body: str) -> list:
        return text_calls(
            [f"To call a tool:\n\n```\n{body}\n```\n"], known={"shell"}, declared=True
        )

    assert found("<function=lookup><parameter=q>x</parameter></function>") == []
    assert found("<function=lookup><parameter=q>x</parameter>") == []  # unreadable, no known name
    assert found("<function=lookup><parameter=q>shell</parameter>")  # a known name near it
    assert found("<function=lookup><parameter=q>sh\\u0065ll</parameter>")  # an escape may spell one
    assert found("<function=lookup><parameter=q>\u0455hell</parameter>")  # a look-alike
    assert found("[TOOL_CALLS]lookup[ARGS]{}")  # refused markup counts in code too, as before


def test_bare_glm_name_counts_when_known_or_alone():
    assert text_calls(["<tool_call>shell</tool_call>"], known={"shell"}, declared=True)
    assert text_calls(["<tool_call>train</tool_call>"], known={"shell"}, declared=True) == []
    assert text_calls(["<tool_call>train</tool_call>"])  # no tools declared: a call
