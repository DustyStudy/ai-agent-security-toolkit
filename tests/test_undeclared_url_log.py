"""Audit records hold no path or query of a URL in an argument the policy does not declare."""

import json
import time
from collections import namedtuple

import pytest

from agentsec.middleware.audit import AuditLogger, MemorySink
from agentsec.middleware.dlp import DlpPolicy
from agentsec.sandbox.adapters import run_anthropic_tool_uses, run_openai_tool_calls
from agentsec.sandbox.guard import Session, ToolGuard
from agentsec.sandbox.policy import Policy
from agentsec.sandbox.replay import learn, replay
from agentsec.types import ToolCall
from tests.conftest import fake_aws_key

URL = "https://files.example/a?user=jane-doe"
CUT = "https://files.example/[url withheld]"
GONE = "https:///[url withheld]"
SECRET = "hunter" + "2abc"
Creds = namedtuple("Creds", ["user", "n"])
TOOLS = ["fetch", "plain", "not_in_the_policy"]


def _guard(profile="balanced", extra=False, **kwargs):
    sink = MemorySink()
    rule = {"allow_extra_args": extra, "args": {"url": {"type": "url"}, "text": {}}}
    policy = Policy.from_dict({"profile": profile, "tools": {"fetch": rule, "plain": {}}})
    audit = AuditLogger(sink)
    return ToolGuard(policy, audit=audit, resolver=lambda h: ["93.184.215.14"], **kwargs), sink


def _run(arguments, tool="fetch", *args, **kwargs):
    guard, sink = _guard(*args, **kwargs)
    guard.authorize(ToolCall(tool, arguments), Session())
    return sink.records


def _logged(*args, **kwargs):
    (record,) = [r for r in _run(*args, **kwargs) if r["event"] == "tool_request"]
    return record["data"]["arguments"]


@pytest.mark.parametrize("profile", ["balanced", "monitor"])
@pytest.mark.parametrize("extra", [True, False])
@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize(
    "arguments",
    [
        {"URL": URL},
        {"next": URL},
        {"next": URL.upper().replace("JANE-DOE", "jane-doe")},
        {"next": f"summarise {URL}, then stop"},
        {"next": f"{URL}\n{URL}"},
        {"next": [(URL,)]},
        {"next": {"a": [{"b": URL}]}},
        {"next": json.dumps({"a": URL})},
        {"next": {URL: 1}},
        {"next": URL.encode()},
        {"next": {URL}},
        {"next": "https://jane-doe:pw@files.example"},
        {"next": "https://files.example\\@jane-doe.example/"},
        {"next": "https://files.example#jane-doe"},
        {"next": f"bob@corp.example{URL}"},
        {URL: "x"},
        {URL: "../../etc/passwd"},
    ],
)
def test_no_record_holds_an_undeclared_url(arguments, tool, extra, profile):
    records = _run(arguments, tool, profile, extra)
    assert records and "jane-doe" not in str(records)


@pytest.mark.parametrize("tool", ["plain", "not_in_the_policy"])
@pytest.mark.parametrize("arguments", [URL, [URL], [["next", URL]], f'{{"URL": "{URL}'])
def test_arguments_that_are_not_an_object(arguments, tool):
    assert "jane-doe" not in str(_run(arguments, tool))


@pytest.mark.parametrize("profile", ["balanced", "monitor"])
@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("arguments", [[["URL", URL]], [URL], URL, 7])
def test_malformed_calls_of_the_helpers(arguments, tool, profile):
    """Refused ones (one ``tool_decision``), and the ones ``monitor`` converts and runs."""
    ran = []
    registry = {"fetch": lambda **kw: ran.append(kw), "plain": lambda **kw: ran.append(kw)}
    guard, sink = _guard(profile)
    block = {"type": "tool_use", "id": "c", "name": tool, "input": arguments}
    run_anthropic_tool_uses(guard, Session(), [block], registry)
    function = {"name": tool, "arguments": json.dumps(arguments)}
    run_openai_tool_calls(guard, Session(), [{"id": "c", "function": function}], registry)
    converts = profile == "monitor" and tool != "not_in_the_policy" and arguments == [["URL", URL]]
    assert ran == ([{"URL": URL}] if converts else [])  # the tool still gets the whole URL
    assert "tool.malformed" in str(sink.records) and "jane-doe" not in str(sink.records)


@pytest.mark.parametrize("profile", ["balanced", "monitor"])
@pytest.mark.parametrize("extra", [True, False])
def test_the_decision_and_the_tools_arguments_do_not_change(extra, profile):
    def decide(arguments):
        guard, _ = _guard(profile, extra)
        call = ToolCall("fetch", arguments)
        before = repr(arguments)
        decision = guard.authorize(call, Session())
        assert repr(call.arguments) == before
        return decision.action, decision.reason_code

    unknown = "allow" if extra else "log" if profile == "monitor" else "block"
    code = None if extra else "tool.unexpected_arg"
    assert decide({"URL": "x"}) == decide({"URL": URL}) == decide({URL: 1}) == (unknown, code)
    internal = decide({"url": "https://10.0.0.5/x"})
    assert internal == ("log" if profile == "monitor" else "block", "arg.invalid")


@pytest.mark.parametrize("profile", ["balanced", "monitor"])
@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize(
    "arguments",
    [
        {"x": json.dumps({"body": f"Log in at https://h.example/login\npassword: {SECRET}"})},
        {"x": f"https://h.example/a\\npassword: {SECRET}".encode()},
        {"x": f'https://h.example/?api_key="{SECRET}"'},
        {"x": f"https://h.example/?password= {SECRET}"},
        {"x": f"curl https://h.example/login?password='zz {SECRET}'"},
        {"x": f"{{'u':'https://h.example/a','password': '{SECRET}'}}"},
        {"x": {"https://h.example/?password": SECRET}},
        {"https://h.example/?password": SECRET},
        {f"https://h.example/?password= {SECRET}": "../../etc/passwd"},
        {"x": URL, "y": Creds("bob", 1)._asdict() | {"password": SECRET}},
        f'{{"u":"https://h.example/x\\npassword: {SECRET}"',
    ],
)
def test_a_secret_next_to_a_url_stays_redacted(arguments, tool, profile):
    records = _run(arguments, tool, profile, extra=True)
    assert records and SECRET not in str(records)


def test_text_the_log_would_hash_is_not_shown_because_the_cut_made_it_short():
    sink = MemorySink()
    guard = ToolGuard(Policy.from_dict({"tools": {}}), audit=AuditLogger(sink, log_content=False))
    guard.authorize(ToolCall("t", {"a": f"{URL}{'x' * 60} private", "b": URL}), Session())
    logged = sink.records[0]["data"]["arguments"]
    assert set(logged["a"]) == {"sha256", "length"} and logged["b"] == CUT


def test_a_callers_own_logger_gets_undeclared_arguments_as_sent():
    class Own:
        def log(self, event, top=None, /, **data):
            records.append((event, data))

    class Odd:
        def __repr__(self):
            raise RuntimeError

    for arguments in ({"a": f"{URL} private", "b": [URL], URL: 1}, {"x": Odd()}):
        records = []
        guard = ToolGuard(Policy.from_dict({"tools": {}}), audit=Own())
        assert not guard.authorize(ToolCall("t", arguments)).allowed
        assert records[0][0] == "tool_request" and records[0][1]["arguments"] == arguments


def test_a_kept_field_is_cut_too():
    sink = MemorySink()
    audit = AuditLogger(sink, log_content=False, keep_fields=("arguments",))
    guard = ToolGuard(Policy.from_dict({"tools": {}}), audit=audit)
    guard.authorize(ToolCall("t", {"a": f"{'words ' * 20}{URL}"}))
    assert sink.records[0]["data"]["arguments"] == {"a": f"{'words ' * 20}{CUT}"}


def test_truncated_text_keeps_its_shape():
    logged = _logged({"page": "see https://h.example/a now. " * 200})["page"]
    assert isinstance(logged["truncated"], str) and logged["length"] == 5800
    assert len(logged["truncated"]) == 4000 and "/a" not in logged["truncated"]


def test_nothing_is_cleaned_without_an_audit_log(monkeypatch):
    monkeypatch.setattr(AuditLogger, "_cleaned", lambda *a: pytest.fail("cleaned for nothing"))
    guard = ToolGuard(Policy.from_dict({"tools": {}}))
    assert not guard.authorize(ToolCall("t", {"a": URL})).allowed
    bad = {"id": "c", "function": {"name": "t", "arguments": "[1]"}}
    (out,) = run_openai_tool_calls(guard, Session(), [bad], {})
    assert "must be a JSON object" in str(out)


def test_only_the_path_and_query_are_withheld():
    assert _logged({"url": URL, "URL": "files.example/a", "text": URL, "next": URL}) == {
        "url": "[url withheld]",
        "URL": GONE,
        "text": URL,  # declared as text
        "next": CUT,
    }
    both = f'see {URL} and "http://[::1]:80/b?c", not https://c.example or a://u@b/ (https://c.example), file:///etc/x'
    assert _logged({"x": both})["x"] == (
        f'see {CUT} and "http://[::1]:80/[url withheld]", not https://c.example or a:///[url withheld] '
        "(https://c.example), file:///[url withheld]"
    )


@pytest.mark.parametrize("tool", TOOLS)
def test_text_without_a_url_stays(tool):
    arguments = {
        "note": "50% / half? see C:\\temp & a/b",
        "code": "// TODO\nx = a // b",
        "rule": "starts with https:// or http://, see [x](https://c.example).",
        "named": Creds("bob", 3),
        "host": "files.example:80",
        "n": [5, 1.5, True, None, {"k": "v"}],
    }
    assert _logged(arguments, tool) == arguments | {"named": {"user": "bob", "n": 3}}


def test_a_host_that_is_not_plain_is_withheld():
    for host in ("files.example;user=x", "files.example%3Fuser=x", "u@files.example", "a\\b"):
        assert _logged({"x": f"https://{host}"}) == {"x": GONE}


def test_names_cut_to_the_same_text_do_not_hide_a_value():
    other = f"{URL}&b"
    assert _logged({"x": {URL: 1, other: 2}}) == {"x": {CUT: 1, f"{CUT}#2": 2}}
    assert _logged({URL: 1, other: 2}) == {CUT: 1, f"{CUT}#2": 2}


def test_nesting_width_and_odd_keys():
    deep = URL
    for _ in range(5000):
        deep = [deep]
    wide = []
    wide += [wide, wide, URL]
    for value in (deep, wide, {10**5000: URL}, {URL.encode(): 1}):
        assert "jane-doe" not in str(_logged({"x": value}))


@pytest.mark.parametrize(
    "unit", ["a", "a.", "://", "a://", "https://a", "a@", "/", "https://a/,", "a-", "[", ":"]
)
def test_the_url_pattern_runs_in_linear_time(unit):
    from agentsec.sandbox.guard import _cut_urls

    started = time.process_time()
    _cut_urls(unit * (1_000_000 // len(unit)))
    _cut_urls("https://" + unit * (1_000_000 // len(unit)))
    assert time.process_time() - started < 5  # about 0.1 s; quadratic takes hours


def test_dlp_and_data_flow_records_do_not_name_a_url():
    dlp = DlpPolicy.from_dict({"categories": {"credentials": {"tool_args": "block"}}})
    records = _run({"x": {URL: {"k": fake_aws_key()}}}, extra=True, dlp=dlp)
    assert "dlp_match" in {r["event"] for r in records} and "jane-doe" not in str(records)

    sink = MemorySink()
    tools = {
        "read": {"returns_untrusted": True},
        "send": {"side_effects": True, "allow_extra_args": True},
    }
    policy = Policy.from_dict({"flow": {"value_labels": True}, "tools": tools})
    guard, session = ToolGuard(policy, audit=AuditLogger(sink)), Session()
    guard.execute(ToolCall("read", {}), lambda: "pay account ACME-4417-9921-0033", session)
    session.tainted = False  # so that the value's own label is the reason
    decision = guard.authorize(ToolCall("send", {URL: "ACME-4417-9921-0033"}), session)
    assert decision.reasons[0] == f"information flow (flow.untrusted_to_sink): argument '{CUT}"
    assert "jane-doe" not in str(sink.records) + str(decision.reasons)


def test_policy_learn_proposes_the_host_and_never_any_host():
    def learned(value):
        records = _run({"u": value}, "new", "monitor")
        return [t["args"] for t in learn(records)["tools"].values()]

    assert learned(URL) == [{"u": {"required": True, "type": "url", "hosts": ["files.example"]}}]
    assert learned("https://u:p@files.example/") in ([], [{}])
    records = _run({"url": URL, "URL": URL}, "fetch", "monitor")
    assert "URL" not in str(learn(records)["tools"])


def test_policy_replay_still_checks_the_host():
    policy = Policy.from_dict({"tools": {"new": {"allow_extra_args": True}}})
    assert replay(policy, _run({"u": URL}, "new"))["actions"] == {"allow": 1}
    assert replay(policy, _run({"u": "http://10.0.0.5/x"}, "new"))["actions"] != {"allow": 1}
