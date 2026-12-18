"""Dec 18 review, lane C pass 4: write-back data flow evasions."""

from __future__ import annotations

import ipaddress
import uuid

import pytest
from pydantic import BaseModel, Field

from agentsec.sandbox.guard import Session, ToolGuard
from agentsec.sandbox.policy import Policy
from agentsec.types import ToolCall

POLICY = Policy.from_dict(
    {
        "tools": {
            "get_customer": {"returns_sensitive": True, "args": {"id": {"type": "string"}}},
            "post_comment": {
                "public_sink": True,
                "side_effects": True,
                "args": {"body": {"type": "string"}, "title": {"type": "string"}},
            },
            "submit_form": {"public_sink": True, "side_effects": True, "allow_extra_args": True},
        },
        "taint": {"enabled": False},
    }
)


def _session(guard: ToolGuard, result: object) -> Session:
    s = Session()
    guard.execute(ToolCall("get_customer", {"id": "42"}), lambda id: result, s)
    return s


def _verdict(guard: ToolGuard, s: Session, name: str, args: dict[str, object]) -> str:
    return guard.evaluate(ToolCall(name, args), s).verdict.value


class _Customer(BaseModel):
    name: str
    api_key: str = Field(exclude=True)


TOKEN = uuid.UUID("9f1c2a7e-5b3d-4e8f-a1c2-7d9e0b4f6a31")


@pytest.mark.parametrize(
    ("result", "shown"),
    [
        ({"api_key": TOKEN}, str(TOKEN)),
        ({"ip": ipaddress.ip_address("10.42.17.199")}, "10.42.17.199"),
        (
            {"ip": ipaddress.ip_address("2001:db8:85a3::8a2e:370:7334")},
            "2001:db8:85a3::8a2e:370:7334",
        ),
        (_Customer(name="Ann", api_key="sk_live_9f8e7d6c5b4a3210"), "sk_live_9f8e7d6c5b4a3210"),
    ],
)
def test_what_the_model_is_shown_is_recorded(result: object, shown: str) -> None:
    guard = ToolGuard(POLICY, dlp=None)
    s = _session(guard, result)
    assert _verdict(guard, s, "post_comment", {"body": f"leak {shown}"}) == "deny"


def test_unrelated_values_after_an_object_result_still_pass() -> None:
    guard = ToolGuard(POLICY, dlp=None)
    s = _session(guard, {"api_key": TOKEN, "c": _Customer(name="Ann", api_key="sk_live_x1y2z3w4")})
    other = uuid.UUID("12345678-1234-5678-1234-567812345678")
    assert _verdict(guard, s, "post_comment", {"body": f"ticket {other}"}) == "allow"
    assert _verdict(guard, s, "post_comment", {"body": "Thanks, fixed in 2.4.1"}) == "allow"
