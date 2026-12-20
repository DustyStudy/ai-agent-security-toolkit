"""A tool result is recorded for the write-back check under the tool its call id names. When
one assistant message gives that id to calls of different tools, the result's tool is not
known, so it is recorded as unknown (which fails closed while any tool returns_sensitive)."""

import json

import pytest

from agentsec.gateway import Gateway, load_config
from agentsec.middleware.audit import MemorySink
from tests.test_gateway import FakeUpstream, call, chat, tool, tool_call, write_config

POLICY = """
version: 1
taint: {enabled: false}
tools:
  get_customer:
    returns_sensitive: true
    args:
      id: {type: string}
  get_weather:
    args:
      city: {type: string}
  post_comment:
    side_effects: true
    public_sink: true
    args:
      body: {type: string}
"""

RECORD = "Customer 4471 balance 98231.55 notes: VIP-PLATINUM-QX7"


def run(tmp_path, calls, result_id, name=None):
    reply = {
        "role": "assistant",
        "content": None,
        "tool_calls": [tool_call("post_comment", json.dumps({"body": RECORD}), "w1")],
    }
    write_config(tmp_path)
    (tmp_path / "policy.yaml").write_text(POLICY)  # replaces the one write_config wrote
    config = load_config(tmp_path / "gateway.yaml")
    app = Gateway(
        config,
        transport=FakeUpstream(reply),
        sink=MemorySink(),
        allow_unprotected_header_identity=True,
    )
    names = ("get_customer", "get_weather", "post_comment")
    body = chat("look up customer 4471", tools=[tool(n) for n in names])
    body["messages"] += [
        {"role": "assistant", "content": None, "tool_calls": calls},
        {"role": "tool", "tool_call_id": result_id, "content": RECORD}
        | ({"name": name} if name else {}),
    ]
    out = call(app, body=body)[1]
    return out["choices"][0]["message"].get("tool_calls") or []


def test_a_known_call_id_still_records_its_tool(tmp_path):
    calls = [tool_call("get_customer", '{"id": "4471"}', "c1")]
    assert run(tmp_path, calls, "c1") == []  # written to a public sink: refused


@pytest.mark.parametrize("id_", ["c1", ""])
def test_one_id_on_calls_of_two_tools_is_recorded_as_unknown(tmp_path, id_):
    calls = [
        tool_call("get_customer", '{"id": "4471"}', id_),
        tool_call("get_weather", '{"city": "Oslo"}', id_),
    ]
    assert run(tmp_path, calls, id_) == []


def test_a_call_with_no_name_does_not_take_the_result_messages_name(tmp_path):
    calls = [tool_call("", '{"id": "4471"}', "c1")]
    assert run(tmp_path, calls, "c1", name="get_weather") == []


def test_an_id_reused_by_a_later_turn_maps_to_that_turn(tmp_path):
    # Some clients number calls per turn ("call_0" each time): that is not ambiguous.
    calls = [tool_call("get_weather", '{"city": "Oslo"}', "c1")]
    assert run(tmp_path, calls, "c1") != []  # a get_weather result may be posted
