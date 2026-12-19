"""L7: the LiteLLM guardrail is secure by default (routes closed, assistant prefill refused)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from agentsec.integrations import litellm_preflight as preflight
from agentsec.integrations.litellm_policy import AgentsecConfigError, check_params

ROOT = Path(__file__).resolve().parents[1]


def test_assistant_prefill_is_refused_unless_turned_off(tmp_path):
    policy = tmp_path / "p.yaml"
    policy.write_text("tools: {}\n", encoding="utf-8")
    base = {"agentsec_policy": str(policy), "agentsec_audit_log": str(tmp_path / "a-{pid}.jsonl")}
    assert check_params(base)[0]["reject_prefill"] is True
    off = {**base, "agentsec_reject_assistant_prefill": False}
    assert check_params(off)[0]["reject_prefill"] is False


@pytest.mark.parametrize(
    ("settings", "refused"),
    [
        (None, "allowed_routes is required"),
        ({}, "allowed_routes is required"),
        ({"allowed_routes": []}, "allowed_routes is required"),
        ({"allowed_routes": "/v1/chat/completions"}, "allowed_routes is required"),
        ({"allowed_routes": ["/v1/chat/completions", "/v1/threads"]}, "never sees: /v1/threads"),
        ({"allowed_routes": ["/V1/Assistants"]}, "never sees"),
        ({"allowed_routes": ["/v1/messages/count_tokens"]}, "never sees"),
        ({"allowed_routes": ["/mcp/tools/call"]}, "never sees"),
    ],
)
def test_preflight_requires_closed_routes(settings, refused):
    with pytest.raises(AgentsecConfigError, match=refused):
        preflight._check_routes(settings)


def test_preflight_accepts_the_tested_route_list():
    preflight._check_routes({"allowed_routes": ["/v1/chat/completions", "/v1/messages"]})


@pytest.mark.parametrize("name", ["config.yaml", "docker/config.yaml"])
def test_example_configs_close_routes_and_keep_defaults(name):
    doc = yaml.safe_load((ROOT / "examples" / "litellm" / name).read_text(encoding="utf-8"))
    preflight._check_routes(doc["general_settings"])
    params = json.dumps(doc["guardrails"])
    assert "agentsec_reject_assistant_prefill" not in params  # the default (true) holds
    assert doc["litellm_settings"]["turn_off_message_logging"] is True
