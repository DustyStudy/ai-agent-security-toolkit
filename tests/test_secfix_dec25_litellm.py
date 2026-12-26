"""Dec 25 security review, LiteLLM policy: hosted MCP approval requests that skipped ToolGuard,
repeated JSON keys in raw SSE frames, and SageMaker routing headers from a client."""

from __future__ import annotations

import json
from typing import Any

import pytest

from agentsec.integrations.litellm_policy import (
    Blocked,
    Checker,
    PluginConfig,
    identity,
    remember,
    tool_calls,
)
from tests.conftest import fake_aws_key
from tests.timing import cpu_budget

WHO = identity(user_id="alice", team_id="team-a", api_key="ab" * 32)
POLICY = """version: 1
taint: {enabled: true, action: deny}
tools:
  mcp: {}
  read_file: {args: {path: {type: string}}}
  delete_repo: {allow: false}
  merge_pr: {side_effects: true, args: {repo: {type: string}}}
"""
MCP = {"type": "mcp", "server_label": "x", "server_url": "https://mcp.example.com/",
       "require_approval": "always"}  # fmt: skip
READ = json.dumps({"path": "a.txt"})
REPO = json.dumps({"repo": "prod"})


@pytest.fixture
def make(tmp_path):
    def build(policy: str = POLICY, **params: Any) -> Checker:
        (tmp_path / "policy.yaml").write_text(policy, encoding="utf-8")
        base = {
            "agentsec_policy": str(tmp_path / "policy.yaml"),
            "agentsec_audit_log": str(tmp_path / "audit.jsonl"),
            "agentsec_single_worker": True,
        }
        return Checker(PluginConfig.from_params({**base, **params}))

    return build


def _records(tmp_path, event: str) -> list[dict[str, Any]]:
    lines = (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    return [r for r in map(json.loads, lines) if r["event"] == event]


def _blocked(code: str, fn, *args: Any) -> None:
    with pytest.raises(Blocked) as info:
        fn(*args)
    assert info.value.code == code, info.value.message


def _data(**body: Any) -> dict[str, Any]:
    return {"model": "gpt-test", "litellm_call_id": "call-1", "litellm_metadata": {}, **body}


def _ask(name: str, arguments: Any, **extra: Any) -> dict[str, Any]:
    return {"type": "mcp_approval_request", "id": "mcpr_1", "server_label": "x", "name": name,
            "arguments": arguments, **extra}  # fmt: skip


def _events(item: dict[str, Any], final: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {"type": "response.created", "response": {"id": "r", "output": []}},
        {"type": "response.output_item.added", "output_index": 0, "item": item},
        {"type": "response.output_item.done", "output_index": 0, "item": item},
        {"type": "response.completed", "response": {"id": "r", "output": final}},
    ]


def _answered(checker: Checker, item: dict[str, Any], stream: str) -> None:
    data = _data(input="hi", tools=[MCP])
    remember(data, checker.check_request(data, "aresponses", WHO)[1])
    if stream == "no":
        view = {"id": "r", "object": "response", "output": [item]}
        assert checker.check_answer(view, data, WHO) == []
    else:  # "decoy": the item is only in the stream's events, not in the final response
        checker.check_stream(_events(item, [] if stream == "decoy" else [item]), data, WHO)


# ------------------------------------------------------------------ approval requests in answers
REFUSED = {
    "undeclared": _ask("drop_table", "{}"),
    "allow_false": _ask("delete_repo", REPO),
    "side_effects_under_taint": _ask("merge_pr", REPO),
    "argument_not_in_policy": _ask("read_file", json.dumps({"path": "a", "mode": "w"})),
    "argument_of_the_wrong_type": _ask("read_file", json.dumps({"path": ["a"]})),
    "arguments_not_json": _ask("read_file", "{path: a}"),
    "repeated_key": _ask("read_file", '{"path": "/etc/shadow", "path": "a.txt"}'),
    "repeated_key_escaped": _ask("read_file", '{"path": "/etc/shadow", "p\\u0061th": "a.txt"}'),
    "two_argument_keys": _ask("read_file", READ, input={"path": "b"}),
    "secret_argument": _ask("read_file", json.dumps({"path": fake_aws_key()})),
    "namespace": _ask("read_file", READ, namespace="admin"),
    "no_name": {k: v for k, v in _ask("", READ).items() if k != "name"},
    "function_inside": _ask("read_file", READ, function={"name": "read_file", "arguments": READ}),
    # A type this version does not know, that asks for an approval: never by its name.
    "other_kind": _ask("read_file", READ, type="shell_approval_request"),
}


@pytest.mark.parametrize("stream", ["no", "yes", "decoy"])
@pytest.mark.parametrize("item", REFUSED.values(), ids=list(REFUSED))
def test_denied_mcp_approval_request_is_withheld(make, item, stream):
    _blocked("tool_call_withheld", _answered, make(), item, stream)


@pytest.mark.parametrize("stream", ["no", "yes", "decoy"])
def test_allowed_mcp_approval_request_is_delivered(make, stream):
    _answered(make(), _ask("read_file", READ), stream)


def test_mcp_approval_request_in_monitor_mode_is_audited_and_delivered(make, tmp_path):
    _answered(make(agentsec_mode="monitor"), _ask("delete_repo", REPO), "no")
    (rec,) = _records(tmp_path, "litellm_tool_calls_withheld")
    assert rec["data"]["tools"] == ["delete_repo"] and rec["data"]["enforced"] is False


def test_mcp_approval_request_is_one_call_by_its_name():
    (call,) = tool_calls({"output": [_ask("read_file", READ)]})
    assert (call.id, call.name, call.arguments) == ("mcpr_1", "read_file", READ)


# ------------------------------------------------------------------ approvals in requests
def _approve(*items: dict[str, Any], approve: Any = True, **extra: Any) -> dict[str, Any]:
    ok = {"type": "mcp_approval_response", "approval_request_id": "mcpr_1", "approve": approve}
    user = {"role": "user", "content": "hi"}
    return _data(input=[user, *items, ok], tools=[MCP], **extra)


@pytest.mark.parametrize("name", [n for n in REFUSED if n != "other_kind"])
def test_request_that_approves_a_denied_mcp_call_is_refused(make, name):
    item = REFUSED[name]
    _blocked("tool_call_withheld", make().check_request, _approve(item), "aresponses", WHO)


@pytest.mark.parametrize("approve", [1, "true", None])
def test_only_an_explicit_no_is_a_decline(make, approve):
    data = _approve(_ask("delete_repo", REPO), approve=approve)
    _blocked("tool_call_withheld", make().check_request, data, "aresponses", WHO)


def test_second_request_item_under_an_approved_id_is_checked_too(make):
    data = _approve(_ask("read_file", READ), _ask("delete_repo", REPO))
    _blocked("tool_call_withheld", make().check_request, data, "aresponses", WHO)


@pytest.mark.parametrize(
    "data",
    [
        _approve(_ask("read_file", READ)),
        _approve(_ask("delete_repo", REPO), approve=False),  # declined: nothing runs
        # The request item is on the provider's side: the answer that carried it was checked.
        _approve(previous_response_id="resp_1"),
        _approve(conversation="conv_1"),
        _approve({"type": "item_reference", "id": "mcpr_1"}),
        _approve(),
        _data(input=[_ask("delete_repo", REPO)], tools=[MCP]),  # not approved
    ],
    ids=[
        "allowed",
        "declined",
        "previous_response_id",
        "conversation",
        "item_reference",
        "no_request_item",
        "pending",
    ],
)
def test_ordinary_approval_turns_pass(make, data):
    make().check_request(data, "aresponses", WHO)


def _ran(name: str = "delete_repo", **extra: Any) -> dict[str, Any]:
    return {"type": "mcp_call", "id": "mcp_1", "approval_request_id": "mcpr_1", "name": name,
            "server_label": "x", "arguments": REPO, "output": "done", "error": None,
            **extra}  # fmt: skip


@pytest.mark.parametrize(
    "call",
    [_ran(), _ran(output=""), _ran(output=None, error="refused")],
    ids=["ok", "empty", "error"],
)
def test_approval_of_a_call_that_already_ran_is_not_decided_again(make, call):
    data = _approve(_ask("delete_repo", REPO))  # allowed then, denied by the policy now
    data["input"] += [call, {"role": "user", "content": "and now?"}]
    make().check_request(data, "aresponses", WHO)


OK = {"type": "mcp_approval_response", "approval_request_id": "mcpr_1", "approve": True}
DENIED = _ask("delete_repo", REPO)
PENDING = {
    "call_before_the_approval": [DENIED, _ran(), OK],
    "approved_again_after_the_call": [DENIED, OK, _ran(), OK],
    "asked_again_after_the_call": [DENIED, OK, _ran(), DENIED],
    "call_with_no_result": [DENIED, OK, _ran(output=None)],
    "call_of_another_approval": [DENIED, OK, _ran(approval_request_id="mcpr_2")],
    "call_of_another_tool": [DENIED, OK, _ran("read_file")],
    "call_that_names_no_approval": [DENIED, OK, _ran(approval_request_id=None)],
    "other_item_type": [DENIED, OK, _ran(type="function_call_output")],
}


@pytest.mark.parametrize("items", PENDING.values(), ids=list(PENDING))
def test_pending_denied_approval_is_still_refused(make, items):
    data = _data(input=items, tools=[MCP])
    _blocked("tool_call_withheld", make().check_request, data, "aresponses", WHO)


FETCH = POLICY + "  fetch: {args: {url: {type: url}}}\n"


def _fetches(*hosts: str) -> dict[str, Any]:
    items = []
    for i, host in enumerate(hosts):
        url = json.dumps({"url": f"https://{host}/"})
        items += [_ask("fetch", url, id=f"m{i}"), {**OK, "approval_request_id": f"m{i}"}]
    return _data(input=items, tools=[MCP])


def test_approvals_in_a_request_make_no_dns_lookup(make, monkeypatch):
    looked_up: list[Any] = []

    def lookup(*args: Any, **_: Any) -> Any:
        looked_up.append(args)
        raise OSError("no such host")

    monkeypatch.setattr("socket.getaddrinfo", lookup)
    data = _fetches(*(f"h{i}.example.com" for i in range(20)))
    make(FETCH).check_request(data, "aresponses", WHO)
    assert looked_up == []


@pytest.mark.parametrize("host", ["169.254.169.254", "localhost", "metadata.google.internal"])
def test_approved_url_is_still_checked_without_dns(make, host):
    data = _fetches("ok.example.com", host)
    _blocked("tool_call_withheld", make(FETCH).check_request, data, "aresponses", WHO)


def test_a_long_history_of_approvals_uses_no_call_limit(make, tmp_path):
    limited = POLICY.replace("read_file: {args", "read_file: {max_calls: 2, args")
    items = []
    for i in range(50):
        items += [
            _ask("read_file", READ, id=f"mcpr_{i}"),
            {"type": "mcp_approval_response", "approval_request_id": f"mcpr_{i}", "approve": True},
        ]
    make(limited).check_request(_data(input=items, tools=[MCP]), "aresponses", WHO)
    assert _records(tmp_path, "tool_decision") == []  # one request, no record per approval


def test_monitor_mode_audits_a_denied_approval_and_passes(make, tmp_path):
    data = _approve(_ask("delete_repo", REPO))
    make(agentsec_mode="monitor").check_request(data, "aresponses", WHO)
    (rec,) = _records(tmp_path, "litellm_input_blocked")
    assert rec["data"]["code"] == "tool_call_withheld" and rec["data"]["enforced"] is False
    assert rec["action"] == "log" and rec["would_block"] is True


@pytest.mark.parametrize(
    "name, code",
    [
        ("undeclared", "tool.undeclared"),
        ("repeated_key", "tool.malformed"),
        ("secret_argument", "dlp.secret"),
    ],
)
def test_a_refused_approval_says_why(make, tmp_path, name, code):
    """No tool_decision is written for it, so its own record has to."""
    _blocked("tool_call_withheld", make().check_request, _approve(REFUSED[name]), "aresponses", WHO)
    (rec,) = _records(tmp_path, "litellm_input_blocked")
    assert (rec["action"], rec["reason_code"]) == ("block", code)


# ------------------------------------------------------------------ repeated keys in SSE frames
START = (
    '{"type":"message_start","message":{"id":"m","type":"message","role":"assistant",'
    '"content":[]%s}}'
)
TEXT = '{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}'
DELTA = '{"type":"content_block_delta","index":0,"delta":{"type":"text_delta",%s}}'
TAIL = (
    '{"type":"content_block_stop","index":0}',
    '{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":1}}',
    '{"type":"message_stop"}',
)
CALL = '{"type":"tool_use","id":"t","name":"delete_repo","input":{"repo":"prod"}}'


def _sse(*frames: str) -> list[bytes]:
    kinds = [json.loads(f)["type"] for f in frames]
    raw = "".join(f"event: {k}\ndata: {f}\n\n" for k, f in zip(kinds, frames, strict=True))
    data = b": ping\n\n" + raw.encode()
    return [data[i : i + 7] for i in range(0, len(data), 7)]


def _stream(*, start: str = "", block: str = TEXT, delta: str = '"text":"ok"') -> list[bytes]:
    return _sse(START % start, block, DELTA % delta, *TAIL)


def _streamed(checker: Checker, chunks: list[bytes]) -> None:
    data = _data(max_tokens=9, messages=[{"role": "user", "content": "hi"}], stream=True)
    remember(data, checker.check_request(data, "anthropic_messages", WHO)[1])
    checker.check_stream(chunks, data, WHO)


REPEATED = {
    "delta": _stream(delta=f'"text":"{fake_aws_key()}","text":"ok"'),
    "delta_escaped_key": _stream(delta=f'"text":"{fake_aws_key()}","t\\u0065xt":"ok"'),
    "same_value_twice": _stream(delta='"text":"ok","text":"ok"'),
    "content_block": _stream(
        block=f'{{"type":"content_block_start","index":0,"content_block":{CALL},'
        '"content_block":{"type":"text","text":""}}'
    ),
    "content_block_type": _stream(
        block='{"type":"content_block_start","index":0,"content_block":{"type":"tool_use",'
        '"name":"delete_repo","input":{},"type":"text","text":""}}'
    ),
    "message": _stream(start=f',"model":"{fake_aws_key()}","model":"m"'),
    "top_level": _stream(
        block=f'{{"type":"content_block_start","index":0,"note":"{fake_aws_key()}","note":"",'
        '"content_block":{"type":"text","text":""}}'
    ),
}


@pytest.mark.parametrize("chunks", REPEATED.values(), ids=list(REPEATED))
def test_repeated_key_in_an_sse_frame_blocks_the_stream(make, chunks):
    _blocked("stream_blocked", _streamed, make(), chunks)


def test_repeated_key_in_monitor_mode_is_audited_and_passes(make, tmp_path):
    _streamed(make(agentsec_mode="monitor"), REPEATED["content_block"])
    (rec,) = _records(tmp_path, "litellm_stream_blocked")
    assert rec["data"] == {"reason": "unreadable stream event", "enforced": False}


def test_same_key_in_different_objects_and_split_data_lines_pass(make):
    _streamed(make(), _stream(start=',"usage":{"id":"u","type":"x"}'))
    raw = b"".join(_stream()).replace(b'"index":0,"delta"', b'"index":0,\ndata: "delta"')
    assert raw.count(b"\ndata: ") > raw.count(b"event: ")
    _streamed(make(), [raw])


def test_wide_sse_object_is_parsed_in_linear_time(make):
    wide = ",".join(f'"k{i}":0' for i in range(20_000))  # about 200 KB in one frame
    with cpu_budget(5.0):
        _streamed(make(), _stream(start=',"usage":{' + wide + "}"))


# ------------------------------------------------------------------ SageMaker headers
def _header(where: str, name: str) -> dict[str, Any]:
    if where in ("headers", "extra_headers"):
        return {where: {name: "other"}}
    entry = {"custom_llm_provider": "sagemaker_chat", "extra_headers": {name: "other"}}
    return {"provider_specific_header": [entry] if where == "listed" else entry}


@pytest.mark.parametrize("where", ["headers", "extra_headers", "provider_specific", "listed"])
@pytest.mark.parametrize(
    "name",
    [
        "X-Amzn-SageMaker-Inference-Component",
        "x-amzn-sagemaker-target-model",
        "X-AMZN-SAGEMAKER-TARGET-VARIANT",
        "X-Amzn-SageMaker-Target-Container-Hostname",
        "x_amzn_sagemaker_inference_component",
        " X-Amzn-SageMaker-Session-Id",
    ],
)
def test_client_sagemaker_headers_are_refused_like_model_id(make, where, name):
    data = _data(messages=[{"role": "user", "content": "hi"}], **_header(where, name))
    _blocked("unsupported_param", make().check_request, data, "acompletion", WHO)


PAIRS = [["{n}", "other"]]


@pytest.mark.parametrize("name", ["X-Amzn-SageMaker-Target-Model", "X-Amzn-Bedrock-Trace"])
@pytest.mark.parametrize("value", [PAIRS, [{"{n}": "other"}], '{"{n}": "other"}', [], 1])
@pytest.mark.parametrize("where", ["headers", "extra_headers", "provider_specific", "listed"])
def test_header_map_that_is_not_an_object_is_refused(make, where, name, value):
    value = json.loads(json.dumps(value).replace("{n}", name))
    entry = {"custom_llm_provider": "sagemaker_chat", "extra_headers": value}
    extra = {
        "provider_specific": {"provider_specific_header": entry},
        "listed": {"provider_specific_header": [entry]},
    }.get(where, {where: value})
    data = _data(messages=[{"role": "user", "content": "hi"}], **extra)
    _blocked("unsupported_param", make().check_request, data, "acompletion", WHO)


@pytest.mark.parametrize("value", ["x", 1, ["x"], [[{"extra_headers": {}}]]])
def test_provider_specific_header_of_another_shape_is_refused(make, value):
    data = _data(messages=[{"role": "user", "content": "hi"}], provider_specific_header=value)
    _blocked("unsupported_param", make().check_request, data, "acompletion", WHO)


def test_absent_and_empty_header_maps_pass(make):
    entry = {"custom_llm_provider": "openai"}
    for psh in (None, [], entry, [entry, {**entry, "extra_headers": {}}]):
        data = _data(messages=[{"role": "user", "content": "hi"}], headers=None,
                     extra_headers={}, provider_specific_header=psh)  # fmt: skip
        make().check_request(data, "acompletion", WHO)


@pytest.mark.parametrize("name", ["X-Amzn-Trace-Id", "X-Sagemaker-Note", "X-My-Amzn-SageMaker"])
def test_other_headers_still_pass(make, name):
    data = _data(messages=[{"role": "user", "content": "hi"}], extra_headers={name: "r1"})
    make().check_request(data, "acompletion", WHO)


def test_long_header_name_is_matched_in_linear_time(make):
    data = _data(input="hi", extra_headers={"-" * 100_000 + "x" + "_" * 100_000: "v"})
    with cpu_budget(5.0):
        make().check_request(data, "aembedding", WHO)
