"""Bedrock CountTokens replies and errors through the final-body gate: a Runtime reply with no
inputTokens is not a count (LiteLLM writes it as 0), and monitor mode audits the would-be
refusal of a reply or an error's headers and sends the original on, as the gate does elsewhere."""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("litellm.integrations.custom_guardrail")

import httpx  # noqa: E402
import litellm  # noqa: E402
from litellm.llms.bedrock.common_utils import BedrockError  # noqa: E402
from litellm.llms.bedrock.count_tokens.handler import BedrockCountTokensHandler  # noqa: E402
from litellm.llms.bedrock.count_tokens.mantle_handler import (  # noqa: E402
    BedrockMantleCountTokensHandler,
)

from agentsec.integrations.litellm import AgentsecGuardrail  # noqa: E402
from tests.conftest import fake_github_token  # noqa: E402

POLICY = str(Path(__file__).resolve().parents[1] / "examples" / "litellm" / "policy.yaml")
_AWS = {"aws_access_key_id": "a", "aws_secret_access_key": "b", "aws_region_name": "us-east-1"}
_CLAUDE = "anthropic.claude-3-5-sonnet-20240620-v1:0"


@pytest.fixture
def gated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    def make(mode: str = "enforce") -> AgentsecGuardrail:
        g = AgentsecGuardrail(
            guardrail_name="agentsec",
            event_hook=["pre_call", "post_call"],
            default_on=True,
            agentsec_policy=POLICY,
            agentsec_audit_log=str(tmp_path / "audit.jsonl"),
            agentsec_single_worker=True,
            agentsec_mode=mode,
        )
        monkeypatch.setattr(litellm, "callbacks", [g])
        return g

    return make


def _records(tmp_path: Path, event: str, count: int = 1) -> list[dict[str, Any]]:
    deadline = time.monotonic() + 5  # written off the event loop
    while True:
        log = tmp_path / "audit.jsonl"
        lines = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
        found = [r for r in map(json.loads, lines) if r["event"] == event]
        if len(found) >= count:
            return found
        assert time.monotonic() < deadline, found
        time.sleep(0.01)


def _count(mantle: bool, answer: httpx.Response) -> Any:
    class Client:
        async def post(self, url: str, **kwargs: Any) -> Any:
            return answer

    handler = BedrockMantleCountTokensHandler() if mantle else BedrockCountTokensHandler()
    return asyncio.run(
        handler.handle_count_tokens_request(
            request_data={"model": "claude", "messages": [{"role": "user", "content": "hi"}]},
            litellm_params=dict(_AWS),
            resolved_model=_CLAUDE,
            client=Client(),  # type: ignore[arg-type]
        )
    )


def _ok(body: Any) -> httpx.Response:
    return httpx.Response(200, json=body, request=httpx.Request("POST", "https://bedrock.test"))


def _denied() -> httpx.Response:
    return httpx.Response(
        403,
        json={"message": "AccessDeniedException"},
        headers={"x-amzn-ErrorMessage": f"bad input {fake_github_token()}"},
        request=httpx.Request("POST", "https://bedrock.test"),
    )


@pytest.mark.parametrize("body", [{}, {"foo": "bar"}], ids=["empty", "garbage"])
def test_runtime_reply_with_no_input_tokens_is_refused(gated, body) -> None:
    gated()
    with pytest.raises(BedrockError) as caught:
        _count(False, _ok(body))
    assert caught.value.status_code == 502
    assert "[agentsec:" in caught.value.message


def test_runtime_reply_of_zero_tokens_is_a_count(gated) -> None:
    gated()
    assert _count(False, _ok({"inputTokens": 0})) == {"input_tokens": 0}


@pytest.mark.parametrize(
    ("mantle", "body", "sent"),
    [
        (False, {}, {"input_tokens": 0}),  # LiteLLM's own reply to it, as is
        (True, {"input_tokens": "many"}, {"input_tokens": "many"}),
    ],
    ids=["runtime-missing", "mantle-not-int"],
)
def test_monitor_mode_audits_a_reply_that_is_not_a_count_and_sends_it(
    gated, tmp_path, mantle, body, sent
) -> None:
    gated("monitor")
    assert _count(mantle, _ok(body)) == sent
    (record,) = _records(tmp_path, "litellm_count_withheld")
    assert record["data"]["part"] == "reply" and record["data"]["enforced"] is False


@pytest.mark.parametrize("mantle", [False, True])
def test_monitor_mode_sends_the_upstream_error_as_is(gated, tmp_path, mantle) -> None:
    gated("monitor")
    answer = _denied()
    with pytest.raises(BedrockError) as caught:
        _count(mantle, answer)
    assert caught.value.status_code == 403
    assert caught.value.response is answer  # its headers too: nothing is withheld
    (record,) = _records(tmp_path, "litellm_count_withheld")
    assert record["data"]["part"] == "error" and record["data"]["enforced"] is False
    assert (record["action"], record["would_block"]) == ("log", True)


@pytest.mark.parametrize("mantle", [False, True])
def test_enforce_mode_drops_the_upstream_error_headers(gated, tmp_path, mantle) -> None:
    gated()
    with pytest.raises(BedrockError) as caught:
        _count(mantle, _denied())
    assert caught.value.status_code == 403
    assert fake_github_token() not in json.dumps(dict(caught.value.headers or {}))
    assert caught.value.response.content == b""
    (record,) = _records(tmp_path, "litellm_count_withheld")
    assert record["data"]["enforced"] is True
    assert (record["action"], record["reason_code"]) == ("block", "output.unscannable")
