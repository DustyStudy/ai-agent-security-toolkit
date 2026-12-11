"""Regression tests for the Dec 10 review, group misc: audit email keys, fuzzer credentials."""

from __future__ import annotations

import pytest

from agentsec.fuzzer.targets import OpenAICompatTarget, _openai_call
from agentsec.middleware import AuditLogger, MemorySink

# Split so secret scanners do not flag a fake fixture key.
FAKE_KEY = "sk-" + "live-ABCDEF0123456789abcdef"

# -- audit: an email address used as a dict key is redacted like a value ----------------------


@pytest.mark.parametrize("log_content", [False, True], ids=["preview", "content"])
def test_audit_email_dict_keys_are_redacted(log_content):
    log = AuditLogger(MemorySink(), log_content=log_content)
    data = log.log("e", args={"bob@x.io": 1}, **{"alice@y.io": 2})["data"]
    assert "bob@x.io" not in str(data) and "alice@y.io" not in str(data)
    assert data["args"] == {"[REDACTED:email]": 1}
    assert data["[REDACTED:email]"] == 2


def test_audit_email_dict_keys_use_the_hmac_form():
    log = AuditLogger(MemorySink(), email_key=b"k")
    args = log.log("e", args={"bob@x.io": 1, "v": "bob@x.io"})["data"]["args"]
    token = args.pop("v")  # key and value map to the same HMAC token
    assert token.startswith("[EMAIL:hmac-sha256:")
    assert args == {token: 1}


# -- fuzzer: credentials stay out of error text -----------------------------------------------


def test_fuzz_lowercase_authorization_header_is_withheld(monkeypatch):
    target = OpenAICompatTarget(
        "https://h.example/v1", "m", headers={"authorization": f"Bearer {FAKE_KEY}"}
    )

    def boom(inp):
        raise ValueError(f"stream error: {FAKE_KEY}")

    monkeypatch.setattr(target, "_call", boom)
    with pytest.raises(RuntimeError, match="withheld") as info:
        target(object())
    assert FAKE_KEY not in str(info.value)


def test_fuzz_lowercase_bearer_scheme_is_stripped():
    target = OpenAICompatTarget(
        "https://h.example/v1", "m", headers={"authorization": f"bearer {FAKE_KEY}"}
    )
    assert FAKE_KEY in target._secrets


def _sse(*events):
    import json

    return "".join(f"data: {json.dumps(e)}\n\n" for e in events) + "data: [DONE]\n\n"


def test_fuzz_stream_error_after_content_does_not_note_the_credential():
    from agentsec.fuzzer.targets import _from_sse

    target = OpenAICompatTarget("https://h.example/v1", "m", headers={"X-Key": FAKE_KEY})
    target._secrets.append(FAKE_KEY)
    text = _sse(
        {"choices": [{"index": 0, "delta": {"content": "hi"}}]}, {"error": {"code": FAKE_KEY}}
    )
    response = _from_sse(text, target._scrub)
    assert not any(FAKE_KEY[:12] in note for note in response.notes)


def test_fuzz_stream_error_cut_to_length_does_not_leak_a_prefix():
    from agentsec.fuzzer.targets import _from_sse

    target = OpenAICompatTarget("https://h.example/v1", "m")
    target._secrets.append(FAKE_KEY)
    with pytest.raises(ValueError) as info:
        _from_sse(_sse({"error": {"code": "y" + "y" * 49 + FAKE_KEY}}), target._scrub)
    assert FAKE_KEY[:12] not in str(info.value)


def test_fuzz_malformed_tool_call_error_does_not_echo_a_cut_credential():
    # The old 200-character cut landed inside the key, so the exact-match check missed it.
    call = {"function": None, "p": "x" * 140, "e": FAKE_KEY}
    with pytest.raises(ValueError) as info:
        _openai_call(call)
    assert FAKE_KEY[:6] not in str(info.value)


def test_fuzz_bad_arguments_error_does_not_echo_an_escaped_credential():
    secret = "abc\\" + FAKE_KEY
    call = {"function": {"name": "t", "arguments": "[1]"}, "e": secret}
    with pytest.raises(ValueError) as info:
        _openai_call(call)
    assert FAKE_KEY[:6] not in str(info.value)


# -- audit: keys that redact to the same text keep every entry --------------------------------


@pytest.mark.parametrize(
    ("raw", "kind"),
    [
        ({"a@x.io": 1, "b@x.io": 2}, "email"),
        ({"ghp_" + "A" * 36: 1, "ghp_" + "B" * 36: 2}, "github_token"),
    ],
    ids=["email-keys", "secret-keys"],
)
def test_audit_colliding_redacted_keys_keep_every_entry(raw, kind):
    log = AuditLogger(MemorySink(), log_content=True)
    args = log.log("e", args=raw)["data"]["args"]
    assert args == {f"[REDACTED:{kind}]": 1, f"[REDACTED:{kind}]#2": 2}


def test_audit_colliding_top_level_keys_keep_every_entry():
    log = AuditLogger(MemorySink(), log_content=True)
    data = log.log("e", **{"a@x.io": 1, "b@x.io": 2})["data"]
    assert data == {"[REDACTED:email]": 1, "[REDACTED:email]#2": 2}


# -- fuzzer: the bearer scheme is parsed, whatever the whitespace -----------------------------


@pytest.mark.parametrize("sep", ["  ", "\t", " \t "], ids=["two-spaces", "tab", "mixed"])
def test_fuzz_bearer_with_extra_whitespace_withholds_the_bare_token(sep):
    target = OpenAICompatTarget(
        "https://h.example/v1", "m", headers={"Authorization": f"Bearer{sep}{FAKE_KEY}"}
    )
    assert FAKE_KEY in target._secrets
    assert FAKE_KEY not in target._scrub(f"echo {FAKE_KEY}")


# -- fuzzer: the real stream call path scrubs a reflected credential --------------------------


def _stream_target(monkeypatch, body: str) -> OpenAICompatTarget:
    """A streaming target whose HTTP layer (the urllib opener under _post) returns ``body``."""
    import io

    from agentsec.fuzzer import targets

    monkeypatch.setenv("AGENTSEC_T", FAKE_KEY)
    monkeypatch.setattr(
        targets._OPENER, "open", lambda req, timeout=None: io.BytesIO(body.encode())
    )
    return OpenAICompatTarget("https://h.example/v1", "m", token="env:AGENTSEC_T", stream=True)


def test_fuzz_stream_call_path_scrubs_the_credential_from_notes(monkeypatch):
    from agentsec.types import AttackInput

    content = {"choices": [{"index": 0, "delta": {"content": "hi"}}]}
    target = _stream_target(monkeypatch, _sse(content, {"error": {"code": FAKE_KEY}}))
    response = target(AttackInput(user_message="u"))
    assert response.text == "hi"
    assert response.notes and not any(FAKE_KEY[:12] in n for n in response.notes)


def test_fuzz_stream_call_path_scrubs_the_credential_from_errors(monkeypatch):
    from agentsec.types import AttackInput

    target = _stream_target(monkeypatch, _sse({"error": {"code": "y" * 50 + FAKE_KEY}}))
    with pytest.raises(Exception) as info:
        target(AttackInput(user_message="u"))
    assert FAKE_KEY[:12] not in str(info.value)
