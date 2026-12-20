"""Per-upstream outbound policy: secrets never reach the model upstream (block or redact)."""

from __future__ import annotations

import copy
import json

import pytest

from agentsec.gateway import ConfigError, Gateway, load_config
from agentsec.middleware.audit import MemorySink
from tests.timing import cpu_budget

from .test_gateway import FakeUpstream, call, write_config

SECRET = "AKIA" + "ABCDEFGHIJKLMNOP"  # obviously fake, AWS-key shaped


def app_for(tmp_path, mode):
    write_config(tmp_path)
    path = tmp_path / "gateway.yaml"
    if mode:
        text = path.read_text().replace(
            "model: llama3.1:8b", f"model: llama3.1:8b\n    outbound: {{on_secret: {mode}}}"
        )
        path.write_text(text)
    up, sink = FakeUpstream(), MemorySink()
    return (
        Gateway(load_config(path), transport=up, sink=sink, allow_unprotected_header_identity=True),
        up,
        sink,
    )


def _tool_call(args):
    return {"id": "c1", "type": "function", "function": {"name": "search", "arguments": args}}


# Every input path a credential can travel; each request carries SECRET in exactly one place.
def _bodies():
    base = [{"role": "user", "content": "hi"}]
    cases = {
        "system": [{"role": "system", "content": f"key {SECRET}"}, *base],
        "developer": [{"role": "developer", "content": f"key {SECRET}"}, *base],
        "user": [{"role": "user", "content": f"key {SECRET}"}],
        "user_text_part": [{"role": "user", "content": [{"type": "text", "text": SECRET}]}],
        "assistant_history": [
            {"role": "user", "content": "a"},
            {"role": "assistant", "content": f"key {SECRET}"},
            {"role": "user", "content": "b"},
        ],
        "assistant_tool_call_args": [
            {"role": "user", "content": "a"},
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [_tool_call(f'{{"q": "{SECRET}"}}')],
            },
            {"role": "tool", "tool_call_id": "c1", "content": "ok"},
            {"role": "user", "content": "b"},
        ],
        "tool_result": [
            {"role": "user", "content": "a"},
            {"role": "assistant", "content": None, "tool_calls": [_tool_call('{"q": "x"}')]},
            {"role": "tool", "tool_call_id": "c1", "content": f"found {SECRET}"},
        ],
    }
    return {k: {"model": "local", "messages": v} for k, v in cases.items()}


BODIES = _bodies()


@pytest.mark.parametrize("path", BODIES)
def test_block_sends_nothing_upstream(tmp_path, path):
    app, up, sink = app_for(tmp_path, "block")
    status, _ = call(app, body=copy.deepcopy(BODIES[path]))
    assert status == 400 and up.requests == []
    rec = [r for r in sink.records if r["event"] == "gateway_outbound_blocked"]
    assert rec and SECRET not in json.dumps(sink.records)


@pytest.mark.parametrize("path", BODIES)
def test_redact_removes_the_secret_before_the_upstream(tmp_path, path):
    app, up, sink = app_for(tmp_path, "redact")
    status, _ = call(app, body=copy.deepcopy(BODIES[path]))
    assert status == 200 and len(up.requests) == 1
    assert SECRET not in json.dumps(up.requests[0])
    assert "gateway_outbound_redacted" in [r["event"] for r in sink.records]
    assert SECRET not in json.dumps(sink.records)


@pytest.mark.parametrize("mode", ["block", "redact"])
@pytest.mark.parametrize(
    "part",
    [
        {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}},
        {"type": "input_audio", "input_audio": {"data": "AAAA", "format": "wav"}},
        {"type": "file", "file": {"file_data": "data:text/plain;base64,AAAA"}},
    ],
)
def test_attachments_are_refused_when_the_policy_is_on(tmp_path, mode, part):
    app, up, sink = app_for(tmp_path, mode)
    body = {"model": "local", "messages": [{"role": "user", "content": [part]}]}
    assert call(app, body=body)[0] == 400 and up.requests == []
    # Only text and images get as far as the outbound policy; other parts are refused at parsing.
    refusal = "gateway_outbound_blocked" if part["type"] == "image_url" else "gateway_rejected"
    assert refusal in [r["event"] for r in sink.records]


def test_off_is_the_default_and_changes_nothing(tmp_path):
    app, up, _ = app_for(tmp_path, None)
    img = {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}}
    body = {"model": "local", "messages": [{"role": "user", "content": [img]}]}
    assert call(app, body=body)[0] == 200
    assert call(app, body=BODIES["user"])[0] == 200
    assert SECRET in json.dumps(up.requests[1])


def test_clean_requests_pass_untouched(tmp_path):
    app, up, sink = app_for(tmp_path, "block")
    assert (
        call(app, body={"model": "local", "messages": [{"role": "user", "content": "hi"}]})[0]
        == 200
    )
    assert up.requests[0]["messages"] == [{"role": "user", "content": "hi"}]
    assert not [r for r in sink.records if "outbound" in r["event"]]


def test_invalid_mode_is_a_config_error(tmp_path):
    write_config(tmp_path)
    path = tmp_path / "gateway.yaml"
    path.write_text(
        path.read_text().replace("model: llama3.1:8b", "model: m\n    outbound: {on_secret: nope}")
    )
    with pytest.raises(ConfigError, match="on_secret"):
        load_config(path)


@pytest.mark.parametrize("mode", ["block", "redact"])
@pytest.mark.parametrize("role", ["user", "tool"])
def test_a_secret_split_across_text_parts_is_blocked(tmp_path, mode, role):
    # Model servers join the parts into one prompt; no single part matches a detector, and a
    # match across parts cannot be redacted in place, so redact blocks too.
    app, up, sink = app_for(tmp_path, mode)
    parts = [{"type": "text", "text": SECRET[:10]}, {"type": "text", "text": SECRET[10:]}]
    msg = {"role": role, "content": parts}
    if role == "tool":
        msg["tool_call_id"] = "c1"
    body = {"model": "local", "messages": [*BODIES["tool_result"]["messages"][:2], msg]}
    status, _ = call(app, body=body)
    assert status == 400 and up.requests == []
    rec = [r for r in sink.records if r["event"] == "gateway_outbound_blocked"]
    assert rec and "request.messages[2].content.(joined)" in rec[0]["data"]["locations"]
    assert SECRET not in json.dumps(sink.records)
    assert SECRET[:10] not in json.dumps(sink.records)
    assert SECRET[10:] not in json.dumps(sink.records)


def _split_runs():
    a, b = SECRET[:10], SECRET[10:]
    calls = [_tool_call('{"q": "x"}'), {**_tool_call('{"q": "y"}'), "id": "c2"}]
    return {
        "user_user": [{"role": "user", "content": a}, {"role": "user", "content": b}],
        "user_parts_then_string": [
            {
                "role": "user",
                "content": [{"type": "text", "text": "x"}, {"type": "text", "text": a}],
            },
            {"role": "user", "content": b},
        ],
        "system_developer": [
            {"role": "system", "content": a},
            {"role": "developer", "content": b},
            {"role": "user", "content": "hi"},
        ],
        "tool_tool": [
            {"role": "user", "content": "q"},
            {"role": "assistant", "content": None, "tool_calls": calls},
            {"role": "tool", "tool_call_id": "c1", "content": a},
            {"role": "tool", "tool_call_id": "c2", "content": b},
        ],
        # [r34] Anthropic and Bedrock merge a tool result and the user text after it.
        "tool_user": [
            {"role": "user", "content": "q"},
            {"role": "assistant", "content": None, "tool_calls": calls[:1]},
            {"role": "tool", "tool_call_id": "c1", "content": a},
            {"role": "user", "content": b},
        ],
    }


@pytest.mark.parametrize("mode", ["block", "redact"])
@pytest.mark.parametrize("case", sorted(_split_runs()))
def test_a_secret_split_across_consecutive_same_turn_messages_is_blocked(tmp_path, mode, case):
    # The model reads consecutive messages of one turn as one text, as it does a message's parts.
    app, up, sink = app_for(tmp_path, mode)
    messages = _split_runs()[case]
    status, _ = call(app, body={"model": "local", "messages": messages})
    assert status == 400 and up.requests == []
    rec = [r for r in sink.records if r["event"] == "gateway_outbound_blocked"]
    first = 2 if case.startswith("tool_") else 0
    assert rec and f"request.messages[{first}].content.(joined)" in rec[0]["data"]["locations"]


def test_a_secret_split_across_turns_is_not_joined(tmp_path):
    # Different turns are separated by the chat template, so their texts are not joined.
    app, up, _ = app_for(tmp_path, "block")
    messages = [
        {"role": "user", "content": SECRET[:10]},
        {"role": "assistant", "content": SECRET[10:]},
        {"role": "user", "content": "ok"},
    ]
    status, _ = call(app, body={"model": "local", "messages": messages})
    assert status == 200 and len(up.requests) == 1


@pytest.mark.parametrize("mode", ["block", "redact", None])
@pytest.mark.parametrize(
    "parts",
    [[SECRET[:10], SECRET[10:]], ['{"password": "', 'Hunter2Secret!x9"}'], ["pw='", "S3cr3t!x'"]],
)
def test_prompt_records_cut_a_secret_split_across_text_parts(tmp_path, mode, parts):
    # Each part was logged in its own prompt record, redacted alone: the halves sat in clear in
    # adjacent records, before outbound DLP blocked (and in off mode, passed) the request.
    app, _, sink = app_for(tmp_path, mode)
    content = [{"type": "text", "text": p} for p in parts]
    call(app, body={"model": "local", "messages": [{"role": "user", "content": content}]})
    logged = json.dumps([r for r in sink.records if r["event"] == "prompt"])
    assert "[REDACTED:" in logged
    assert parts[1].strip("'\"}")[2:] not in logged


_BASIC = "dXNlcjpwYXNz" + "d29yZA=="


@pytest.mark.parametrize("mode", ["block", "redact", None])
@pytest.mark.parametrize(
    ("parts", "secret"),
    [
        (["export API_TOKEN=abcd1234", "--password hunter2xyz"], "hunter2xyz"),
        (["export API_TOKEN=abcd1234_", "Author" + "ization: Basic " + _BASIC], _BASIC),
        (["export API_TOKEN=abcd1234_", "Author" + "ization: Basic ", _BASIC], _BASIC),
        (["export API_TOKEN=abcd1234", "--password ", "hunter2xyz"], "hunter2xyz"),
    ],
)
def test_prompt_record_join_cut_over_a_key_keeps_its_value_redacted(tmp_path, mode, parts, secret):
    # The join match ran over the second part's flag or header name and cut it, so the logger
    # no longer saw a key and wrote the value after it in clear.
    app, _, sink = app_for(tmp_path, mode)
    content = [{"type": "text", "text": p} for p in parts]
    call(app, body={"model": "local", "messages": [{"role": "user", "content": content}]})
    assert secret not in json.dumps(sink.records)


def test_joined_parts_block_a_flag_whose_boundary_the_previous_part_defeats(tmp_path):
    # In the join "abcd1234--password" has no boundary before the flag; per part, the flag has
    # no value and the value no flag. A window starting at the part boundary sees both.
    app, up, _ = app_for(tmp_path, "block")
    parts = ["export API_TOKEN=abcd1234", "--password ", "hunter2xyz"]
    content = [{"type": "text", "text": p} for p in parts]
    status, _ = call(
        app, body={"model": "local", "messages": [{"role": "user", "content": content}]}
    )
    assert status == 400 and up.requests == []


def test_parts_that_are_clean_when_joined_pass(tmp_path):
    app, up, _ = app_for(tmp_path, "block")
    parts = [{"type": "text", "text": "hello "}, {"type": "text", "text": "world"}]
    body = {"model": "local", "messages": [{"role": "user", "content": parts}]}
    assert call(app, body=body)[0] == 200 and len(up.requests) == 1


def test_a_key_block_one_line_per_part_is_blocked_under_redact(tmp_path):
    # Redacting the header part alone hid the rest from the joined scan, so the key body went
    # upstream in clear. Assembled at runtime so this file holds no contiguous key block.
    kind = "RSA " + "PRIVATE KEY"
    body = [
        "MIIEowIBAAKCAQEAsecretmaterialAAAAAAAAAAAAAAAA",
        "ZZZZsecretmaterialBBBBBBBBBBBBBBBBBBBBBBBB",
    ]
    lines = ["-----BEGIN " + kind + "-----", *body, "-----END " + kind + "-----"]
    parts = [{"type": "text", "text": line + "\n"} for line in lines]
    app, up, sink = app_for(tmp_path, "redact")
    status, _ = call(app, body={"model": "local", "messages": [{"role": "user", "content": parts}]})
    assert status == 400 and up.requests == []
    rec = [r for r in sink.records if r["event"] == "gateway_outbound_blocked"]
    assert rec and "request.messages[0].content.(joined)" in rec[0]["data"]["locations"]


@pytest.mark.parametrize("mode", ["block", "redact"])
@pytest.mark.parametrize("keyword", ['password = "', "db_password: "])
def test_a_keyword_in_one_part_and_its_value_in_the_next_is_blocked(tmp_path, mode, keyword):
    # The assignment detectors report only the value's span, which lies inside the second part;
    # that part alone has no keyword, so the per-part scan finds nothing to redact.
    value = "Xk9vQ2mLp7rTzz88QwErTy"
    parts = [{"type": "text", "text": keyword}, {"type": "text", "text": value + '"'}]
    app, up, sink = app_for(tmp_path, mode)
    status, _ = call(app, body={"model": "local", "messages": [{"role": "user", "content": parts}]})
    assert status == 400 and up.requests == []
    rec = [r for r in sink.records if r["event"] == "gateway_outbound_blocked"]
    assert rec and "request.messages[0].content.(joined)" in rec[0]["data"]["locations"]
    dlp = [r for r in sink.records if r["event"] == "dlp_match" or "outbound" in r["event"]]
    assert value not in json.dumps(dlp)


def test_a_secret_inside_one_of_several_parts_is_still_redacted(tmp_path):
    app, up, _ = app_for(tmp_path, "redact")
    parts = [{"type": "text", "text": "hello "}, {"type": "text", "text": f"key {SECRET}"}]
    body = {"model": "local", "messages": [{"role": "user", "content": parts}]}
    assert call(app, body=body)[0] == 200 and len(up.requests) == 1
    assert SECRET not in json.dumps(up.requests)


def test_a_secret_a_scan_window_edge_cuts_inside_one_part_is_still_redacted(tmp_path):
    # Joined past the scan limit, the text is scanned in windows overlapping by half; one window
    # edge cuts this value, giving a shorter match inside the per-part span. That is not a new
    # finding: the per-part scan already redacts the whole value, so the request is not blocked.
    value = "Qw8rTz2mLp7XkV9nB4sD6fGhJ1aZcE3yU5iO0pRt"
    texts = [" " * 150_000, " " * (49_980 - 9) + "api_key: " + value + " " * 10_000]
    parts = [{"type": "text", "text": t} for t in texts]
    app, up, sink = app_for(tmp_path, "redact")
    status, _ = call(app, body={"model": "local", "messages": [{"role": "user", "content": parts}]})
    assert status == 200 and len(up.requests) == 1
    assert value not in json.dumps(up.requests)
    assert [r for r in sink.records if r["event"] == "gateway_outbound_redacted"]


def test_a_split_key_behind_fifty_redacted_keys_is_blocked_under_redact(tmp_path):
    # The joined scan kept only MAX_MATCH_RECORDS (50) matches, so 50 whole keys in front cut
    # the cross-part match: the padding was redacted and both halves went upstream.
    pad = " ".join("AKIA" + f"{i:04d}" + "QWERTYUIOPZX" for i in range(60))
    parts = [
        {"type": "text", "text": f"{pad} {SECRET[:10]}"},
        {"type": "text", "text": SECRET[10:]},
    ]
    app, up, sink = app_for(tmp_path, "redact")
    status, _ = call(app, body={"model": "local", "messages": [{"role": "user", "content": parts}]})
    assert status == 400 and up.requests == []
    assert [r for r in sink.records if r["event"] == "gateway_outbound_blocked"]


def test_joined_scan_of_many_parts_full_of_keys_stays_linear():
    # Every part's redacted spans were checked one by one against every joined match, so 40
    # parts of 240 keys (each ending in half a key) took ~16 s; merged spans + bisect ~2.5 s.

    from agentsec.gateway.outbound import joined, upstream_policy
    from agentsec.middleware.dlp import DlpPolicy

    pad = " ".join("AKIA" + f"{i:06d}" + "QWERTYUIOP" for i in range(240))
    parts = [{"type": "text", "text": f"{SECRET[10:]} {pad} {SECRET[:10]}"} for _ in range(40)]
    policy = upstream_policy(DlpPolicy(), "redact", "off")
    with cpu_budget(8):
        hits = joined([{"role": "user", "content": parts}], policy)
    assert hits and {h.action for h in hits} == {"block"}


PASSWORD = "Tr0ub4dor" + "&3horse"  # only its key name marks it as a credential


def _keyed_bodies():
    user = {"role": "user", "content": "hi"}
    tool = {"type": "function", "function": {"name": "search", "parameters": {}}}
    prop = {"type": "string", "default": PASSWORD}
    tool["function"]["parameters"] = {"type": "object", "properties": {"password": prop}}
    schema = {"type": "object", "properties": {"api_token": {"const": PASSWORD}}}
    fmt = {"type": "json_schema", "json_schema": {"name": "r", "schema": schema}}
    history = [
        {"role": "assistant", "content": None, "tool_calls": [_tool_call({"auth": PASSWORD})]},
        {"role": "tool", "tool_call_id": "c1", "content": "ok"},
        user,
    ]
    return {
        "tool_call_args_object": {"messages": history},
        "tool_schema_default": {"messages": [user], "tools": [tool]},
        "response_format_const": {"messages": [user], "response_format": fmt},
    }


@pytest.mark.parametrize("mode", ["block", "redact"])
@pytest.mark.parametrize("case", sorted(_keyed_bodies()))
def test_a_password_under_a_credential_key_in_an_object_is_blocked(tmp_path, mode, case):
    # screen() scanned each dict value without its key, so a password only its key name marks
    # went upstream when it sat in a JSON object (it was caught as JSON text).
    app, up, sink = app_for(tmp_path, mode)
    status, _ = call(app, body={"model": "local", **_keyed_bodies()[case]})
    assert status == 400 and up.requests == []
    assert [r for r in sink.records if r["event"] == "gateway_outbound_blocked"]


def test_a_key_redacted_in_place_under_a_credential_key_is_not_blocked(tmp_path):
    args = {"api_key": SECRET, "q": "x"}
    history = [{"role": "assistant", "content": None, "tool_calls": [_tool_call(args)]}]
    app, up, _ = app_for(tmp_path, "redact")
    status, _ = call(
        app, body={"model": "local", "messages": [*history, {"role": "user", "content": "b"}]}
    )
    assert status == 200 and len(up.requests) == 1
    assert SECRET not in json.dumps(up.requests)


def test_nesting_too_deep_for_the_keyed_scan_is_blocked(tmp_path):
    args: dict = {"password": PASSWORD}
    for _ in range(80):
        args = {"a": args}
    history = [{"role": "assistant", "content": None, "tool_calls": [_tool_call(args)]}]
    app, up, _ = app_for(tmp_path, "redact")
    status, _ = call(
        app, body={"model": "local", "messages": [*history, {"role": "user", "content": "b"}]}
    )
    assert status == 400 and up.requests == []


def test_a_schema_with_a_password_property_is_no_credential(tmp_path):
    prop = {"type": "string", "description": "the user's password"}
    tool = {"type": "function", "function": {"name": "search", "parameters": {}}}
    tool["function"]["parameters"] = {"type": "object", "properties": {"password": prop}}
    body = {"model": "local", "messages": [{"role": "user", "content": "hi"}], "tools": [tool]}
    app, up, _ = app_for(tmp_path, "block")
    assert call(app, body=body)[0] == 200 and len(up.requests) == 1


@pytest.mark.parametrize("mode", [None, "block"])
def test_a_key_under_a_credential_key_is_recorded_once(tmp_path, mode):
    # screen() reports it at its path; the keyed pass finds the same value again as
    # "secret: <key>" and must not add a second dlp_match.
    history = [
        {"role": "assistant", "content": None, "tool_calls": [_tool_call({"api_key": SECRET})]}
    ]
    app, up, sink = app_for(tmp_path, mode)
    status, _ = call(
        app, body={"model": "local", "messages": [*history, {"role": "user", "content": "b"}]}
    )
    found = [r for r in sink.records if r["event"] == "dlp_match"]
    assert len(found) == 1 and found[0]["data"]["location"].endswith(".api_key")
    assert status == (400 if mode else 200)


@pytest.mark.parametrize("args", [{"auth": "none"}, {"auth_mode": "none"}, {"token_type": "auto"}])
def test_a_benign_value_is_blocked_only_under_a_credential_key(tmp_path, args):
    # Documented trade-off: only the key marks a password like "sunshine", so any value of 4 or
    # more characters under a credential key blocks; a setting named otherwise passes.
    history = [{"role": "assistant", "content": None, "tool_calls": [_tool_call(args)]}]
    app, up, _ = app_for(tmp_path, "block")
    status, _ = call(
        app, body={"model": "local", "messages": [*history, {"role": "user", "content": "b"}]}
    )
    assert status == (400 if "auth" in args else 200)


def test_upstream_outbound_mode_never_loosens_a_stricter_group_mode():
    from agentsec.gateway.outbound import upstream_policy
    from agentsec.middleware.dlp import DlpPolicy

    group = DlpPolicy.from_dict(
        {
            "categories": {
                "credentials": {"upstream": "block"},
                "nhi": {"upstream": "block"},
                "pii": {"upstream": "block", "kinds": {"us_ssn": {"upstream": "block"}}},
            }
        }
    )
    policy = upstream_policy(group, "redact", "redact")
    for kind in ("aws_access_key_id", "github_token", "us_ssn", "email"):
        assert policy.mode(kind, "upstream") == "block", kind
    # A weaker group mode is still raised by the upstream's setting.
    assert upstream_policy(DlpPolicy(), "redact", "redact").mode("us_ssn", "upstream") == "redact"
    # A weaker per-kind override rises to the upstream's mode, not to the stricter category's.
    group = DlpPolicy.from_dict(
        {
            "categories": {
                "pii": {"upstream": "block", "kinds": {"email": {"upstream": "monitor"}}},
                "credentials": {"upstream": "block", "kinds": {"jwt": {"upstream": "monitor"}}},
            }
        }
    )
    policy = upstream_policy(group, "redact", "redact")
    assert policy.mode("email", "upstream") == policy.mode("jwt", "upstream") == "redact"
