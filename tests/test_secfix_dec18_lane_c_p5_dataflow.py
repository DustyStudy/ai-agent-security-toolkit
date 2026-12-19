"""Dec 18 review, lane C pass 5: write-back data flow evasions (invisible characters, UTF-16)."""

from __future__ import annotations

import pytest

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
                "args": {"body": {"type": "string"}},
            },
        },
        "taint": {"enabled": False},
    }
)
EMAIL = "carlos.ruiz@corp.example"
TICKET = "INT-7731-ZQX-48812"


def _verdict(result: object, body: str) -> str:
    guard = ToolGuard(POLICY)
    s = Session()
    guard.execute(ToolCall("get_customer", {"id": "42"}), lambda id: result, s)
    return guard.evaluate(ToolCall("post_comment", {"body": body}), s).verdict.value


@pytest.mark.parametrize(
    "ch",
    ["\ufe0f", "\ufe00", "\U000e0100", "\u034f", "\u180b", "\u180f", "\u115f", "\u1160"]
    + ["\u3164", "\uffa0", "\u17b4", "\u17b5", "\x00"],
)
@pytest.mark.parametrize("secret", [EMAIL, TICKET])
def test_default_ignorable_character_inside_a_recorded_token_is_still_caught(
    ch: str, secret: str
) -> None:
    body = f"contact {secret[:5]}{ch}{secret[5:]}"
    assert _verdict(f"email {EMAIL} ticket {TICKET}", body) == "deny"


def test_emoji_variation_selector_in_unrelated_text_is_allowed() -> None:
    body = "Thanks team \u2764\ufe0f great work \u263a\ufe0f see you 1\ufe0f\u20e3"
    assert _verdict(f"email {EMAIL} ticket {TICKET}", body) == "allow"


@pytest.mark.parametrize("enc", ["utf-16", "utf-16-le", "utf-16-be"])
@pytest.mark.parametrize("secret", [EMAIL, TICKET])
def test_utf16_bytes_result_is_recorded(enc: str, secret: str) -> None:
    result = f"Jos\u00e9 email {EMAIL} ticket {TICKET}".encode(enc)
    assert _verdict(result, f"ref {secret}") == "deny"


def test_utf16_five_word_run_is_recorded() -> None:
    result = "the patient was diagnosed with stage four lymphoma".encode("utf-16-le")
    assert _verdict(result, "patient was diagnosed with stage four lymphoma") == "deny"


def test_utf8_bytes_result_unchanged() -> None:
    result = f"email {EMAIL} ticket {TICKET}".encode()
    assert _verdict(result, f"ref {TICKET}") == "deny"
    assert _verdict(result, "nothing to see here today") == "allow"
