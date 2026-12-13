"""Round 28 fixes in the LiteLLM policy: the cost of many small text parts (audit redaction that
ignored cancellation, per-join scans with no budget) and Bedrock guardrail headers from a client."""

from __future__ import annotations

import json
import threading
import time
from typing import Any

import pytest

from agentsec.integrations import litellm_policy as lp
from agentsec.integrations.litellm_policy import (
    CANCEL,
    Blocked,
    Cancelled,
    Checker,
    PluginConfig,
    audit_parts,
    identity,
)

WHO = identity(user_id="alice", team_id="team-a", api_key="ab" * 32)
POLICY = "version: 1\ntools: {}\n"


@pytest.fixture
def make(tmp_path):
    def build(dlp: str | None = None, **params: Any) -> Checker:
        (tmp_path / "policy.yaml").write_text(POLICY, encoding="utf-8")
        base = {
            "agentsec_policy": str(tmp_path / "policy.yaml"),
            "agentsec_audit_log": str(tmp_path / "audit.jsonl"),
            "agentsec_single_worker": True,
        }
        if dlp is not None:
            (tmp_path / "dlp.yaml").write_text(dlp, encoding="utf-8")
            base["agentsec_dlp"] = str(tmp_path / "dlp.yaml")
        return Checker(PluginConfig.from_params({**base, **params}))

    return build


def _records(tmp_path, event: str) -> list[dict[str, Any]]:
    lines = (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    return [r for r in map(json.loads, lines) if r["event"] == event]


def _data(**body: Any) -> dict[str, Any]:
    return {"model": "gpt-test", "litellm_call_id": "call-1", "litellm_metadata": {}, **body}


def _parts(n: int, size: int = 2) -> list[dict[str, Any]]:
    return [{"type": "text", "text": "x" * (size - 1) + chr(97 + i % 26)} for i in range(n)]


def _blocked(code: str, fn, *args: Any) -> Blocked:
    with pytest.raises(Blocked) as info:
        fn(*args)
    assert info.value.code == code, info.value.message
    return info.value


# ------------------------------------------------------------------ cancellation (finding 0, 3)
def test_audit_parts_stops_once_cancelled_mid_scan(monkeypatch):
    stop = threading.Event()
    real = lp.find_sensitive
    calls = []

    def scan(*args: Any, **kwargs: Any) -> Any:
        calls.append(1)
        stop.set()  # the hook gives up while the windows are being scanned
        return real(*args, **kwargs)

    monkeypatch.setattr(lp, "find_sensitive", scan)
    token = CANCEL.set(stop)
    try:
        with pytest.raises(Cancelled):
            audit_parts(["ab"] * 50)
    finally:
        CANCEL.reset(token)
    assert len(calls) == 1


# ------------------------------------------------------------------ part-join budget (0, 3, 31)
@pytest.mark.parametrize(
    ("call_type", "body"),
    [
        ("atext_completion", {"prompt": ["a."] * 8000}),
        ("acompletion", {"messages": [{"role": "user", "content": _parts(2000)}]}),
        ("acompletion", {"messages": [{"role": "user", "content": f"b{i}"} for i in range(2000)]}),
        # Many turns, each under the budget alone: the conversation's join is refused first.
        (
            "acompletion",
            {
                "messages": [
                    {"role": ("user", "assistant")[t % 2], "content": _parts(150)}
                    for t in range(40)
                ]
            },
        ),
        # Single-character parts.
        ("acompletion", {"messages": [{"role": "user", "content": _parts(1000, 1)}]}),
    ],
)
def test_many_tiny_parts_are_refused_quickly(make, tmp_path, call_type, body):
    checker = make()
    start = time.monotonic()
    _blocked("too_many_parts", checker.check_request, _data(**body), call_type, WHO)
    assert time.monotonic() - start < 3.0
    (rec,) = _records(tmp_path, "litellm_input_blocked")
    assert rec["data"]["code"] == "too_many_parts" and rec["data"]["enforced"] is True


def test_many_tiny_parts_in_monitor_mode_fail_the_check_and_are_recorded(make, tmp_path):
    checker = make(agentsec_mode="monitor")
    with pytest.raises(lp._Stop):  # the hook records a failed check and lets it through
        checker.check_request(_data(prompt=["a."] * 8000), "atext_completion", WHO)
    (rec,) = _records(tmp_path, "litellm_input_blocked")
    assert rec["data"]["code"] == "too_many_parts" and rec["data"]["enforced"] is False


def test_ordinary_chats_of_short_messages_still_pass(make):
    checker = make()
    chat = [
        {"role": ("user", "assistant")[i % 2], "content": f"ok sure thing {i}."} for i in range(200)
    ]
    checker.check_request(_data(messages=chat), "acompletion", WHO)
    checker.check_request(
        _data(messages=[{"role": "user", "content": _parts(60)}]), "acompletion", WHO
    )


def test_a_split_secret_in_a_few_parts_is_still_found(make):
    # The per-join windows stay: a key split across parts after a word character is found.
    checker = make(dlp="categories:\n  credentials: {upstream: block}\n")
    texts = ("abcd1234_", "pass", "word=", "Hunter2Hunter2!")
    data = _data(
        messages=[{"role": "user", "content": [{"type": "text", "text": t} for t in texts]}]
    )
    _blocked("dlp_input", checker.check_request, data, "acompletion", WHO)


def test_audit_parts_over_budget_withholds_every_part():
    parts = ["ab"] * 4000
    out = audit_parts(parts, budget=True)  # as the LiteLLM hooks call it
    assert out == ["[REDACTED:scan_limit]"] * len(parts)  # one per part: the gateway zips them


def test_final_body_gate_refuses_many_tiny_parts_quickly(make):
    checker = make()
    body = {"model": "gpt-test", "messages": [{"role": "user", "content": _parts(4000)}]}
    start = time.monotonic()
    assert checker.final_body_problem(body, WHO, "acompletion") == ("too_many_parts", "")
    assert time.monotonic() - start < 3.0


# ------------------------------------------------------------------ Bedrock headers (finding 25)
@pytest.mark.parametrize(
    "extra",
    [
        {"extra_headers": {"X-Amzn-Bedrock-GuardrailIdentifier": "gr-x"}},
        {"extra_headers": {"x-amzn-bedrock-guardrailversion": "DRAFT"}},
        {"headers": {"X-AMZN-BEDROCK-GUARDRAILIDENTIFIER": "gr-x"}},
        {"extra_headers": {"x_amzn_bedrock_guardrailidentifier": "gr-x"}},
        {"extra_headers": {" X-Amzn-Bedrock-Trace": "ENABLED"}},
        {"extra_headers": {"X-Amzn-Bedrock-PerformanceConfig-Latency": "optimized"}},
        {
            "provider_specific_header": {
                "custom_llm_provider": "bedrock",
                "extra_headers": {"X-Amzn-Bedrock-GuardrailIdentifier": "gr-x"},
            }
        },
        {
            "provider_specific_header": [
                {
                    "custom_llm_provider": "bedrock",
                    "extra_headers": {"x-amzn-bedrock-guardrailversion": "1"},
                }
            ]
        },
    ],
)
def test_client_bedrock_headers_are_refused_like_guardrail_config(make, extra):
    checker = make()
    data = _data(model="invoke-guarded", messages=[{"role": "user", "content": "hi"}], **extra)
    _blocked("unsupported_param", checker.check_request, data, "acompletion", WHO)


def test_other_client_headers_still_pass(make):
    checker = make()
    data = _data(
        messages=[{"role": "user", "content": "hi"}],
        extra_headers={"X-Request-Id": "r1", "x-amzn-trace-id": "Root=1-abc"},
    )
    checker.check_request(data, "acompletion", WHO)
