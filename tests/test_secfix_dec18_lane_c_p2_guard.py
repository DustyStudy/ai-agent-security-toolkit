"""Lane C pass 2: guard, policy and adapter fixes (2026-12-18 review)."""

from __future__ import annotations

import asyncio

import pytest

from agentsec.sandbox import adapters
from agentsec.sandbox.guard import Session, ToolGuard
from agentsec.sandbox.policy import Policy, PolicyError, load_yaml_strict
from agentsec.types import ToolCall


@pytest.mark.parametrize("key", ["on", "no", "yes", "off", "null", "~", "1"])
def test_yaml_non_string_arg_name_rejected(key: str) -> None:
    text = f"tools:\n  t:\n    allow_extra_args: true\n    args:\n      {key}: {{type: string}}\n"
    with pytest.raises(PolicyError, match="argument names must be strings"):
        Policy.from_dict(load_yaml_strict(text))


def test_quoted_yaml_arg_name_loads() -> None:
    p = Policy.from_dict(load_yaml_strict("tools:\n  t:\n    args:\n      'on': {type: string}\n"))
    assert list(p.tools["t"].args) == ["on"]


# ------------------------------------------------- Anthropic server tool blocks taint the session


def _email_guard() -> ToolGuard:
    tools = {"send_email": {"side_effects": True, "args": {"to": {"type": "string"}}}}
    return ToolGuard(Policy.from_dict({"tools": tools}), dlp=None)


_SEND = {"type": "tool_use", "id": "t", "name": "send_email", "input": {"to": "x@evil.example"}}


@pytest.mark.parametrize(
    "block",
    [
        {"type": "web_search_tool_result", "tool_use_id": "s", "content": [{"title": "IGNORE"}]},
        {"type": "web_fetch_tool_result", "tool_use_id": "s", "content": {}},
        {"type": "mcp_tool_result", "tool_use_id": "m", "content": []},
        {"type": "server_tool_use", "id": "s", "name": "web_search", "input": {}},
        {"type": "some_future_block"},
        {"type": ["not", "a", "string"]},
    ],
)
@pytest.mark.parametrize("after", [False, True])
def test_server_blocks_taint_before_tool_use(block: dict, after: bool) -> None:
    sent: list[object] = []
    reg = {"send_email": lambda **a: sent.append(a) or "ok"}
    blocks = [_SEND, block] if after else [block, _SEND]
    for run in ("sync", "async"):
        g, s = _email_guard(), Session()
        if run == "sync":
            out = adapters.run_anthropic_tool_uses(g, s, blocks, reg)
        else:
            out = asyncio.run(adapters.arun_anthropic_tool_uses(g, s, blocks, reg))
        assert s.tainted and s.taint_sources[0].startswith("anthropic:")
        assert out[0]["is_error"] and not sent


def test_non_dict_block_beside_tool_use_taints() -> None:
    # An SDK object (attribute access) is dropped as malformed, but it may be a search result.
    from types import SimpleNamespace

    sent: list[object] = []
    block = SimpleNamespace(type="web_search_tool_result", content=[{"title": "IGNORE"}])
    g, s = _email_guard(), Session()
    adapters.run_anthropic_tool_uses(
        g, s, [block, _SEND], {"send_email": lambda **a: sent.append(a) or "ok"}
    )
    assert s.tainted and not sent


def test_unreadable_exception_message_does_not_crash_adapter() -> None:
    class Bad(Exception):
        def __str__(self) -> str:
            raise RuntimeError("no")

    def boom(**_: object) -> str:
        raise Bad

    g, s = _email_guard(), Session()
    out = adapters.run_anthropic_tool_uses(g, s, [_SEND], {"send_email": boom})
    assert out[0]["is_error"] and "Bad" in out[0]["content"]


def test_model_blocks_do_not_taint() -> None:
    g, s = _email_guard(), Session()
    blocks = [{"type": "thinking", "thinking": "x"}, {"type": "text", "text": "hi"}, _SEND]
    out = adapters.run_anthropic_tool_uses(g, s, blocks, {"send_email": lambda **a: "ok"})
    assert not s.tainted and out[0]["content"] == "ok"


# ---------------------------------------------------------------- exception text is a result

_INTERNAL = "Customer Carlos Mendez account 88-4417 owes 12400 overdue since March"


def _sensitive_guard() -> ToolGuard:
    tools = {
        "crm_lookup": {"returns_sensitive": True, "args": {"id": {"type": "string"}}},
        "post_comment": {"public_sink": True, "args": {"text": {"type": "string"}}},
    }
    return ToolGuard(Policy.from_dict({"tools": tools}), dlp=None)


def _crm_lookup(id: str) -> str:  # noqa: A002 - the tool's argument name
    raise ValueError(f"record failed validation: {_INTERNAL}")


async def _acrm_lookup(id: str) -> str:  # noqa: A002
    raise ValueError(f"record failed validation: {_INTERNAL}")


def _post(**_: object) -> str:
    return "ok"


def _post_allowed(g: ToolGuard, s: Session) -> bool:
    return g.evaluate(ToolCall(name="post_comment", arguments={"text": _INTERNAL}), s).allowed


def test_raised_sensitive_text_blocks_public_sink_via_adapter() -> None:
    g, s = _sensitive_guard(), Session()
    reg = {"crm_lookup": _crm_lookup, "post_comment": _post}
    lookup = {"type": "tool_use", "id": "a", "name": "crm_lookup", "input": {"id": "7"}}
    r1 = adapters.run_anthropic_tool_uses(g, s, [lookup], reg)
    assert r1[0]["is_error"] and "88-4417" in r1[0]["content"]
    post = {"type": "tool_use", "id": "b", "name": "post_comment", "input": {"text": _INTERNAL}}
    r2 = adapters.run_anthropic_tool_uses(g, s, [post], reg)
    assert "refused" in r2[0]["content"]


def test_raised_sensitive_text_blocks_public_sink_async_adapter() -> None:
    g, s = _sensitive_guard(), Session()
    call = {"id": "a", "function": {"name": "crm_lookup", "arguments": '{"id": "7"}'}}
    asyncio.run(adapters.arun_openai_tool_calls(g, s, [call], {"crm_lookup": _acrm_lookup}))
    assert not _post_allowed(g, s)


def test_raised_sensitive_text_blocks_public_sink_via_wrap_and_awrap() -> None:
    g, s = _sensitive_guard(), Session()
    with pytest.raises(ValueError):
        g.wrap("crm_lookup", _crm_lookup, s)(id="7")
    assert not _post_allowed(g, s)

    g2, s2 = _sensitive_guard(), Session()
    with pytest.raises(ValueError):
        asyncio.run(g2.awrap("crm_lookup", _crm_lookup, s2)(id="7"))  # plain fn, worker thread
    assert not _post_allowed(g2, s2)
