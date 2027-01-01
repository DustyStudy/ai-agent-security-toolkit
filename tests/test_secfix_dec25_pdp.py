"""PDP fixes from the December 25 review: per-caller profiles, bounded session records and
checks, token file lines, log escapes, deeply nested credential arguments."""

from __future__ import annotations

import io
import json
import sys
import threading
import time
from collections import Counter

import pytest

pytest.importorskip("cryptography")

from agentsec import profiles  # noqa: E402
from agentsec.integrations import claude_code  # noqa: E402
from agentsec.middleware.classifier import EnsembleScanner  # noqa: E402
from agentsec.middleware.redact import DEFAULT_MAX_SCAN_CHARS  # noqa: E402
from agentsec.middleware.validators import OutputGuard  # noqa: E402
from agentsec.pdp import credentials as cr  # noqa: E402
from agentsec.pdp import engine as engine_mod  # noqa: E402
from agentsec.pdp import server as server_mod  # noqa: E402
from agentsec.pdp.auth import TokenFile, authenticate, load_tokens  # noqa: E402
from agentsec.pdp.engine import MAX_TOOL_CHARS, BadRequest, Engine, Tenant, load_tenants  # noqa: E402
from agentsec.pdp.server import PdpServer  # noqa: E402
from agentsec.pdp.sessions import MAX_SOURCE_CHARS, MAX_SOURCES, session_key  # noqa: E402
from agentsec.policy import load_policy  # noqa: E402
from agentsec.sandbox import Policy  # noqa: E402
from tests.conftest import fake_aws_key  # noqa: E402
from tests.test_l5_pdp import INJECTION, req  # noqa: E402

TOOLS = {
    "read": {"allow": True, "args": {"path": {"type": "string"}}},
    "crm": {"returns_sensitive": True},
    "send": {"side_effects": True, "allow_extra_args": True},
}
POLICY = {"version": 2, "tools": TOOLS, "taint": {"action": "approve"}}
SCRIPT = "x <script>a()</script>"
LINK = '{"u": "https:\\/\\/docs.example\\/x"}'  # only the strict allow-list reads this as a URL


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.delenv(profiles.ENV, raising=False)
    monkeypatch.delenv("AGENTSEC_STATE_URL", raising=False)
    monkeypatch.delenv("AGENTSEC_CLASSIFIER_URL", raising=False)


def _policy(**extra) -> Policy:
    return Policy.from_dict({**POLICY, **extra})


def _out(eng: Engine, text: str, caller: str = "ci") -> dict:
    return eng.check_output(caller, {"text": text})


# ---------------------------------------------------------------- output check profile


@pytest.mark.parametrize("where", ["flag", "policy", "tenant"])
def test_strict_output_check_ignores_a_monitor_environment(tmp_path, monkeypatch, where):
    monkeypatch.setenv(profiles.ENV, "monitor")
    if where == "flag":
        eng = Engine(_policy(), tmp_path, profile="strict")
    elif where == "policy":
        eng = Engine(_policy(profile="strict"), tmp_path)
    else:
        eng = Engine(_policy(), tmp_path, tenants={"ci": Tenant(profile="strict")})
    assert _out(eng, SCRIPT)["action"] == "block"
    secret = _out(eng, "k " + fake_aws_key())
    assert secret["action"] == "log" and fake_aws_key() not in secret["redacted"]
    assert "docs.example" not in _out(eng, LINK)["redacted"]


def test_balanced_output_check_ignores_a_strict_environment(tmp_path, monkeypatch):
    monkeypatch.setenv(profiles.ENV, "strict")
    assert _out(Engine(_policy(), tmp_path, profile="balanced"), LINK)["action"] == "allow"


def test_monitor_tenant_reports_and_returns_no_rewritten_text(tmp_path):
    eng = Engine(
        _policy(), tmp_path, profile="balanced", tenants={"watch": Tenant(profile="monitor")}
    )
    for text in (SCRIPT, "k " + fake_aws_key()):
        out = _out(eng, text, "watch")
        assert (out["action"], out["would_block"]) == ("log", True)
        assert "redacted" not in out
    assert _out(eng, SCRIPT)["action"] == "block"  # the others stay enforced


def test_an_explicit_output_guard_serves_every_caller(tmp_path):
    guard = OutputGuard([])
    eng = Engine(
        _policy(),
        tmp_path,
        profile="balanced",
        output_guard=guard,
        tenants={"t": Tenant(profile="strict")},
    )
    assert eng.rules("t").output_guard is eng.rules("ci").output_guard is guard


def test_each_profile_gets_its_own_scanner(tmp_path, monkeypatch):
    built: list = []

    def fake(config=None, *, profile=None, service_only=False):
        built.append((profile, service_only))
        return real(config, profile="balanced")

    real = engine_mod.build_scanner
    monkeypatch.setattr(engine_mod, "build_scanner", fake)
    monkeypatch.setattr(claude_code, "build_scanner", fake)
    eng = Engine(_policy(), tmp_path, profile="balanced", tenants={"s": Tenant(profile="strict")})
    assert sorted(built) == [("balanced", False), ("strict", False)]  # none is built per request
    assert eng.rules("s").scanner is not eng.rules("ci").scanner
    built.clear()
    eng.check_tool_result("s", {"tool": "read", "session_id": "s", "result": "hi"})
    assert built == [("strict", True)]


# ---------------------------------------------------------------- tenants file


def _tenants(tmp_path, entry: str, own: str = "", server=POLICY, profile="strict"):
    (tmp_path / "own.yaml").write_text(own + "version: 2\ntools: {}\n")
    (tmp_path / "t.yaml").write_text(f"version: 1\ntenants:\n  ci: {{{entry}}}\n")
    return load_tenants(tmp_path / "t.yaml", server_policy=server, server_profile=profile)["ci"]


def test_a_tenant_policy_is_built_under_the_right_profile(tmp_path):
    strict = _tenants(tmp_path, "policy: own.yaml").policy
    assert strict is not None and strict.profile == "strict"
    limits = (strict.max_total_calls, strict.rate_limit, strict.flow)
    for entry in ("policy: own.yaml, profile: strict", "profile: strict"):
        policy = _tenants(tmp_path, entry, profile="balanced").policy
        assert policy is not None and policy.profile == "strict"
        assert (policy.max_total_calls, policy.rate_limit, policy.flow) == limits
    loose = _tenants(tmp_path, "policy: own.yaml", profile="balanced").policy
    assert loose is not None and loose.max_total_calls != limits[0]
    # The server's own tools come along when only the profile differs.
    kept = _tenants(tmp_path, "profile: strict", profile="balanced").policy
    assert kept is not None and set(kept.tools) == set(TOOLS)


@pytest.mark.parametrize("blank", ["profile:\n", "profile: null\n", "profile: ~\n"])
def test_a_blank_profile_in_a_policy_file_names_none(tmp_path, monkeypatch, blank):
    # It used to fall back to $AGENTSEC_PROFILE or balanced, on a strict server too.
    monkeypatch.setenv(profiles.ENV, "balanced")
    want = _tenants(tmp_path, "policy: own.yaml").policy
    for entry, server in (("", "strict"), (", profile: strict", "balanced")):
        got = _tenants(tmp_path, "policy: own.yaml" + entry, own=blank, profile=server).policy
        assert got == want and got.profile == "strict"
    # The server's own policy file and the gateway's go the same way.
    data = {"version": 2, "tools": {}, "profile": None}
    assert load_policy(data, profile="strict") == want
    assert data["profile"] is None  # the caller's mapping is not changed


def test_a_tenant_policy_file_keeps_its_explicit_settings(tmp_path):
    own = _tenants(tmp_path, "policy: own.yaml, profile: strict", own="max_total_calls: 7\n")
    assert own.policy is not None and own.policy.max_total_calls == 7
    named = _tenants(tmp_path, "policy: own.yaml", own="profile: balanced\n")
    assert named.policy is not None and named.policy.profile == "balanced"


def test_a_tenant_whose_profile_disagrees_with_its_policy_file_is_refused(tmp_path):
    with pytest.raises(ValueError, match="make them agree"):
        _tenants(tmp_path, "policy: own.yaml, profile: strict", own="profile: balanced\n")


# ---------------------------------------------------------------- session record


def test_a_session_record_does_not_grow_with_what_the_caller_sends(tmp_path):
    eng = Engine(_policy(), tmp_path, profile="balanced")
    for i in range(MAX_SOURCES + 10):
        eng.check_input("ci", {"text": "x", "untrusted": True, "source": f"{i}" + "A" * 50_000})
    record = json.loads(eng.store.get("session:" + session_key("ci")))
    assert len(record["taint"]) == MAX_SOURCES
    assert max(map(len, record["taint"])) == MAX_SOURCE_CHARS
    # Cut or not, the session is tainted.
    call = {"tool": "send", "session_id": "s", "arguments": {}}
    assert eng.check_tool_call("ci", call)["action"] == "ask"


def test_a_record_written_before_the_caps_shrinks_and_stays_tainted(tmp_path):
    eng = Engine(_policy(), tmp_path, profile="balanced")
    eng.check_input("ci", {"text": "x", "untrusted": True, "source": "web"})
    key = "session:" + session_key("ci")
    record = json.loads(eng.store.get(key))
    record["taint"] = [f"{i}" + "A" * 10_000 for i in range(200)]
    eng.store.set(key, json.dumps(record).encode())
    call = {"tool": "send", "session_id": "s", "arguments": {}}
    assert eng.check_tool_call("ci", call)["action"] == "ask"
    assert len(eng.store.get(key)) < MAX_SOURCES * (MAX_SOURCE_CHARS + 10) + 2000


@pytest.mark.parametrize("check", ["check_tool_call", "check_tool_result"])
def test_a_tool_name_longer_than_any_real_one_is_refused(tmp_path, check):
    eng = Engine(_policy(), tmp_path, profile="balanced")
    body = {"session_id": "s", "result": INJECTION}
    with pytest.raises(BadRequest, match="longer than"):
        getattr(eng, check)("ci", {**body, "tool": "T" * (MAX_TOOL_CHARS + 1)})
    getattr(eng, check)("ci", {**body, "tool": "T" * MAX_TOOL_CHARS})


# ---------------------------------------------------------------- bounded checks


def test_fingerprinting_a_result_holds_no_session_lease(tmp_path, monkeypatch):
    eng = Engine(_policy(), tmp_path, profile="balanced")
    held = threading.local()
    real_lock, real_record = eng.sessions.locked, engine_mod.ToolGuard.record_result

    def locked(key):
        lock = real_lock(key)

        class Lock:
            def __enter__(self):
                held.now = True
                return lock.__enter__()

            def __exit__(self, *exc):
                held.now = False
                return lock.__exit__(*exc)

        return Lock()

    def record(self, *a, **k):
        assert not getattr(held, "now", False)
        return real_record(self, *a, **k)

    monkeypatch.setattr(eng.sessions, "locked", locked)
    monkeypatch.setattr(engine_mod.ToolGuard, "record_result", record)
    eng.check_tool_result("ci", {"tool": "crm", "session_id": "s", "result": "carlos@corp.example"})
    flow = json.loads(eng.store.get("session:" + session_key("ci")))["flow"]
    assert flow["sources"] == ["crm"] and flow["sensitive"]


def test_a_result_that_expands_past_the_budget_is_recorded_as_overflow_quickly(tmp_path):
    eng = Engine(_policy(), tmp_path, profile="balanced")
    started = time.monotonic()
    # One U+FDFA is 18 characters after NFKC.
    eng.check_tool_result("ci", {"tool": "crm", "session_id": "s", "result": "\ufdfa" * 300_000})
    assert time.monotonic() - started < 15  # was 28 to 48 s, past the 30 s lease
    flow = json.loads(eng.store.get("session:" + session_key("ci")))["flow"]
    assert flow["overflow"] is True


@pytest.mark.parametrize("unit", ["<", "![](", "a@b.", "\u202e<"])
def test_an_output_too_long_to_scan_is_blocked_without_reading_it(tmp_path, unit):
    eng = Engine(_policy(), tmp_path, profile="balanced")
    text = unit * (1_000_000 // len(unit))
    started = time.monotonic()
    out = _out(eng, text)
    assert out["action"] == "block" and time.monotonic() - started < 3  # was 16 to 18 s


def test_long_ordinary_output_within_the_limit_still_passes(tmp_path):
    eng = Engine(_policy(), tmp_path, profile="balanced")
    text = ("The quick brown fox. " * 10_000)[: DEFAULT_MAX_SCAN_CHARS - 10]
    assert _out(eng, text)["action"] == "allow"


def test_large_checks_take_turns_and_leave_small_ones_alone():
    heavy, big = server_mod._HeavyChecks(), server_mod.HEAVY_BYTES + 1
    order: list[str] = []
    release = threading.Event()

    def run(caller: str) -> None:
        with heavy.slot(caller, big) as mine:
            assert mine
            order.append(caller)
            release.wait(20)

    flood = [threading.Thread(target=run, args=("evil",)) for _ in range(6)]
    for t in flood:
        t.start()
    _until(lambda: order == ["evil"] and heavy._waiting["evil"] == 5)
    with heavy.slot("evil", server_mod.HEAVY_BYTES) as mine:  # a small check does not wait
        assert mine
    with heavy.slot("ok", big) as mine:  # one caller cannot take the second slot
        assert mine
    assert order == ["evil"]
    release.set()
    for t in flood:
        t.join(20)
    assert order == ["evil"] * 6
    assert not heavy._running and not heavy._waiting and not heavy._served


def test_the_caller_served_longest_ago_goes_next(monkeypatch):
    monkeypatch.setattr(server_mod, "HEAVY_SLOTS", 1)
    heavy, big = server_mod._HeavyChecks(), server_mod.HEAVY_BYTES + 1
    order: list[str] = []
    gate = threading.Event()

    def run(caller: str) -> None:
        with heavy.slot(caller, big):
            order.append(caller)
            gate.wait(20)

    threads = [threading.Thread(target=run, args=("evil",)) for _ in range(4)]
    for t in threads:
        t.start()
    _until(lambda: heavy._waiting["evil"] == 3)
    threads.append(threading.Thread(target=run, args=("ok",)))
    threads[-1].start()
    _until(lambda: heavy._waiting["ok"] == 1)
    gate.set()
    for t in threads:
        t.join(20)
    assert order.index("ok") == 1


def test_a_caller_with_several_checks_in_flight_gets_its_share_of_turns(monkeypatch):
    monkeypatch.setattr(server_mod, "HEAVY_SLOTS", 1)
    heavy, big = server_mod._HeavyChecks(), server_mod.HEAVY_BYTES + 1
    turns: Counter[str] = Counter()
    stop = threading.Event()

    def loop(caller: str) -> None:
        while not stop.is_set():
            with heavy.slot(caller, big) as mine:
                turns[caller] += mine
                # Until all the others wait: a thread the OS holds back delays the next turn
                # instead of missing it, so the counts show the order and not the machine's load.
                while not stop.is_set() and not all(
                    n in heavy._waiting for n in names if n != caller
                ):
                    time.sleep(0.0005)

    # Three callers send one check at a time (each leaves and comes back), one sends four.
    names = ["a", "b", "c", *["team"] * 4]
    threads = [threading.Thread(target=loop, args=(n,)) for n in names]
    for t in threads:
        t.start()
    _until(lambda: sum(turns.values()) >= 200)
    stop.set()
    for t in threads:
        t.join(20)
    assert turns["team"] >= 25, turns  # was 1 or 2: it always went last
    assert min(turns[n] for n in "abc") >= 25, turns
    assert not heavy._running and not heavy._waiting and not heavy._served


def test_a_slot_is_given_back_on_an_error_and_refused_after_the_wait(monkeypatch):
    monkeypatch.setattr(server_mod, "HEAVY_WAIT_S", 0.05)
    heavy, big = server_mod._HeavyChecks(), server_mod.HEAVY_BYTES + 1
    with pytest.raises(RuntimeError), heavy.slot("a", big):
        raise RuntimeError
    with heavy.slot("a", big) as first, heavy.slot("a", big) as second:
        assert first and not second
    with heavy.slot("a", big) as again:
        assert again
    assert not heavy._running and not heavy._waiting and not heavy._served


def _until(ready, timeout: float = 20) -> None:
    end = time.monotonic() + timeout
    while not ready():
        assert time.monotonic() < end
        time.sleep(0.005)


@pytest.fixture
def server(tmp_path):
    srv = PdpServer(
        ("127.0.0.1", 0), Engine(_policy(), tmp_path, profile="balanced"), {"t" * 40: "ci"}
    )
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()


def test_the_server_answers_429_when_a_large_check_gets_no_slot(server, monkeypatch):
    monkeypatch.setattr(server_mod, "HEAVY_WAIT_S", 0.05)
    auth = {"Authorization": "Bearer " + "t" * 40}
    big = {"text": "The quick brown fox. " * 500}
    with server.heavy.slot("ci", server_mod.HEAVY_BYTES + 1):
        status, headers, body = req(server, "POST", "/v1/check/output", big, auth)
        assert status == 429 and headers["Retry-After"] == "1"
        assert json.loads(body)["reason_code"] == "pdp.rate_limited"
        assert req(server, "POST", "/v1/check/output", {"text": "hi"}, auth)[0] == 200
    assert req(server, "POST", "/v1/check/output", big, auth)[0] == 200


def test_only_a_scan_that_waits_for_a_classifier_gets_the_larger_limit(server, monkeypatch):
    monkeypatch.setattr(server_mod, "HEAVY_WAIT_S", 0.05)
    rules = server.engine.rules("ci")
    scanner = EnsembleScanner(lambda parts: [0.0] * len(parts))
    monkeypatch.setattr(
        server.engine, "_default", engine_mod.Rules(**{**rules.__dict__, "scanner": scanner})
    )
    auth = {"Authorization": "Bearer " + "t" * 40}
    big = {"text": "The quick brown fox. " * 500}
    with server.heavy.slot("ci", server_mod.HEAVY_BYTES_CLASSIFIER + 1):
        assert req(server, "POST", "/v1/check/input", big, auth)[0] == 200
        assert req(server, "POST", "/v1/check/output", big, auth)[0] == 429


# ---------------------------------------------------------------- waits inside a large check

PAD = "The quick brown fox. " * 200
CI, OTHER = {"Authorization": "Bearer " + "t" * 40}, {"Authorization": "Bearer " + "u" * 40}


@pytest.fixture
def one_slot(tmp_path, monkeypatch):
    """A PDP with one slot for large checks and a ``fetch`` tool whose URL host is resolved."""
    monkeypatch.setattr(server_mod, "HEAVY_SLOTS", 1)
    fetch = {"allow": True, "allow_extra_args": True, "args": {"url": {"type": "url"}}}
    policy = Policy.from_dict({"version": 2, "tools": {"fetch": fetch}})
    srv = PdpServer(
        ("127.0.0.1", 0),
        Engine(policy, tmp_path, profile="balanced"),
        {"t" * 40: "ci", "u" * 40: "other"},
        envoy_identity_header="x-user",
    )
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()


@pytest.fixture
def slow_dns(monkeypatch):
    """(a lookup has started, let it answer, what it answers: addresses or an error)"""
    started, answer = threading.Event(), threading.Event()
    result: list = ["93.184.216.34"]

    def resolve(host):
        started.set()
        answer.wait(20)
        if isinstance(result[0], Exception):
            raise result[0]
        return result

    monkeypatch.setattr(claude_code, "DNS_TIMEOUT", 20)
    monkeypatch.setattr(claude_code, "_default_resolver", resolve)
    yield started, answer, result
    answer.set()


def _large_call(srv, via: str) -> tuple[threading.Thread, list]:
    args = {"url": "https://a.example.com/", "note": PAD}
    if via == "check":
        path, headers = "/v1/check/tool-call", CI
        body: dict = {"tool": "fetch", "session_id": "s", "arguments": args}
    else:
        path = "/envoy/ext_authz/mcp"
        headers = {"x-agentsec-pdp-token": "t" * 40, "x-user": "ann"}
        headers["Content-Type"] = "application/json"
        params = {"name": "fetch", "arguments": args}
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}
    got: list = []
    t = threading.Thread(target=lambda: got.append(req(srv, "POST", path, body, headers)))
    t.start()
    return t, got


@pytest.mark.parametrize("via", ["check", "envoy"])
@pytest.mark.parametrize("fails", [False, True])
def test_a_slow_lookup_holds_no_slot(one_slot, slow_dns, monkeypatch, via, fails):
    monkeypatch.setattr(server_mod, "HEAVY_WAIT_S", 5)
    started, answer, result = slow_dns
    if fails:
        result[0] = OSError("no such host")
    call, got = _large_call(one_slot, via)
    assert started.wait(20)
    for who in (OTHER, CI):  # another caller, and another check of the same one
        assert req(one_slot, "POST", "/v1/check/output", {"text": PAD}, who)[0] == 200
    assert not got
    answer.set()
    call.join(20)
    status, _headers, body = got[0]
    assert json.loads(body)["action"] == ("block" if fails else "allow")
    assert status == (403 if fails and via == "envoy" else 200)
    # The Envoy route frees the slot just after it sends the reply.
    _until(lambda: not one_slot.heavy._running and not one_slot.heavy._served)


@pytest.mark.parametrize("via", ["check", "envoy"])
@pytest.mark.parametrize("fails", [False, True])
def test_a_check_that_gets_no_slot_after_its_lookup_is_429(
    one_slot, slow_dns, monkeypatch, via, fails
):
    # The work after the lookup is CPU again: it must not run without a slot.
    started, answer, result = slow_dns
    if fails:
        result[0] = OSError("no such host")
    call, got = _large_call(one_slot, via)
    assert started.wait(20)
    monkeypatch.setattr(server_mod, "HEAVY_WAIT_S", 0.05)
    with one_slot.heavy.slot("other", server_mod.HEAVY_BYTES + 1) as mine:
        assert mine
        answer.set()
        call.join(20)
        assert one_slot.heavy._running == {"other"}
    status, headers, body = got[0]
    assert status == 429 and headers["Retry-After"] == "1"
    assert json.loads(body)["action"] == "block"
    # Not counted as a call: it was never allowed.
    key = session_key("ci", "ann" if via == "envoy" else None)
    assert one_slot.engine.sessions.load(key).total_calls == 0


def test_a_wait_for_a_busy_session_holds_no_slot_and_a_wait_for_a_slot_no_session(
    one_slot, slow_dns
):
    slow_dns[1].set()
    heavy, sessions = one_slot.heavy, one_slot.engine.sessions
    with sessions.locked(session_key("ci")):
        call, got = _large_call(one_slot, "check")
        _until(lambda: heavy._turns == 1 and not heavy._running)
        other = heavy.slot("other", server_mod.HEAVY_BYTES + 1)
        assert other.__enter__()
    # The session is free and "other" has the slot: the call waits for it with the session let go.
    _until(lambda: heavy._waiting["ci"] == 1)
    with sessions.locked(session_key("ci")):
        assert not got
    other.__exit__(None, None, None)
    call.join(20)
    assert got[0][0] == 200 and json.loads(got[0][2])["action"] == "allow"
    assert sessions.load(session_key("ci")).total_calls == 1
    assert not heavy._running and not heavy._waiting and not sessions._local


# ---------------------------------------------------------------- token file

A, B, C = "a" * 40, "b" * 40, "c" * 40


def test_a_byte_order_mark_is_no_part_of_the_first_caller(tmp_path):
    f = tmp_path / "tokens"
    f.write_bytes(b"\xef\xbb\xbfci " + C.encode() + b"\n")
    assert load_tokens(f) == {C: "ci"}
    who = authenticate(TokenFile(f), C)
    assert who is not None and who.caller == "ci"


@pytest.mark.parametrize("name", ["\u200bci", "c\u200di", "ci\ufeff", "c\x00i", "c\u202ei"])
def test_an_invisible_character_in_a_caller_name_is_refused(tmp_path, name):
    f = tmp_path / "tokens"
    f.write_text(f"{name} {C}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="line 1.*invisible") as e:
        load_tokens(f)
    assert C not in str(e.value)


@pytest.mark.parametrize(
    "line",
    [
        "#ci {C}",
        "# ci {C}",
        "ci {C} expires=2020-01-01T00:00:00",  # no zone
        "ci {C} expires=2020-01-01T00:00:00Z",
        "ci {C} expires=soon",
        "ci {C} revoked",
        "ci {C}\nci {C} expires=2020-01-01T00:00:00Z",  # on two lines
        "ci {C}\nci {C} revoked",
        "ci\u200b {C}",
        "",
    ],
)
def test_a_revoked_line_counts_though_another_line_is_broken(tmp_path, line):
    f = tmp_path / "tokens"
    f.write_text(f"bob {B}\nci {C}\n", encoding="utf-8")
    tokens = TokenFile(f, poll_s=0)
    assert authenticate(tokens, C) is not None
    f.write_text(f"bob {B}\n{line.replace('{C}', C)}\nnew short\n", encoding="utf-8")
    assert authenticate(tokens, C) is None
    who = authenticate(tokens, B)  # a typo elsewhere does not log everyone out
    assert who is not None and who.caller == "bob"


def test_a_broken_file_moves_a_kept_token_but_admits_no_new_one(tmp_path):
    f = tmp_path / "tokens"
    f.write_text(f"ci {C}\n")
    tokens = TokenFile(f, poll_s=0)
    f.write_bytes(f"low {C}\nnew {A}\n".encode() + b"x\xff " + B.encode() + b"\n")
    who = authenticate(tokens, C)
    assert who is not None and who.caller == "low"
    assert authenticate(tokens, A) is None
    f.write_text(f"low {C}\nnew {A}\n")
    assert authenticate(tokens, A) is not None


# ---------------------------------------------------------------- log, credentials


def test_the_request_log_escapes_control_characters(server, monkeypatch):
    err = io.StringIO()
    monkeypatch.setattr(sys, "stderr", err)
    from tests._http_helpers import connect

    with connect(("127.0.0.1", server.server_port), 30) as s:
        s.sendall(b"GET /\x1b[2J\x9b31m\\x HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        while s.recv(4096):
            pass
    _until(lambda: "GET" in err.getvalue())
    line = err.getvalue()
    assert not set(line.rstrip("\n")) & {chr(c) for c in (*range(0x20), *range(0x7F, 0xA0))}
    assert "\\x1b[2J\\x9b31m\\x5cx" in line


@pytest.mark.parametrize("raw", [b"[" * 100_000, b"[" * 100_000 + b"]" * 100_000])
def test_deeply_nested_arguments_are_a_credential_error(raw):
    private, public = cr.generate_keypair()
    token = cr.mint_credential(cr.load_private_key(private), "t", {"a": 1}, now=1000)
    cache = cr.ReplayCache()
    with pytest.raises(cr.CredentialError):
        cr.verify_credential(token, public, "t", raw, now=1001, replay=cache)
    # The failed try did not use the credential up.
    assert cr.verify_credential(token, public, "t", b'{"a":1}', now=1001, replay=cache)
