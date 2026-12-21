"""PDP caller auth: token expiry, hot reload without restart, per-session credentials."""

from __future__ import annotations

import http.client
import json
import os
import threading

import pytest

pytest.importorskip("cryptography")
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from agentsec import keys  # noqa: E402
from agentsec.pdp import auth  # noqa: E402
from agentsec.pdp.credentials import mint_credential  # noqa: E402

# Live loopback sockets: Windows retries a dropped SYN after 3 s, so loaded runners need room.
LIVE_S = 30.0

A = "a" * 40
B = "b" * 40
NOW = 1_800_000_000  # 2027-01-15


class Clock:
    def __init__(self) -> None:
        self.wall, self.mono = float(NOW), 0.0

    def time(self) -> float:
        return self.wall

    def monotonic(self) -> float:
        return self.mono


def _tf(path, clock: Clock, **kw) -> auth.TokenFile:
    return auth.TokenFile(path, clock=clock.time, monotonic=clock.monotonic, **kw)


def _write(path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    st = path.stat()  # bump mtime so a same-second rewrite is still seen
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))


def test_expiry_is_honoured(tmp_path) -> None:
    f = tmp_path / "tokens"
    _write(f, f"ci {A} expires=2027-01-15T08:00:00Z\nops {B}\n")
    clock = Clock()
    clock.wall = 1_800_000_000 - 1  # 2027-01-15T08:00:00Z minus 1 s
    tf = _tf(f, clock)
    assert auth.find_caller(tf, A) == "ci"
    clock.wall += 1
    assert auth.find_caller(tf, A) is None  # expired: 401 like an unknown token
    assert auth.find_caller(tf, B) == "ops"
    assert auth.load_tokens(f, now=clock.wall) == {B: "ops"}


@pytest.mark.parametrize(
    ("line", "error"),
    [
        (f"ci {A} expires=tomorrow", "ISO 8601"),
        (f"ci {A} expires=2027-01-15T08:00:00", "needs a zone"),
        (f"ci {A} extra", "expected"),
    ],
)
def test_bad_expiry_lines_are_refused(tmp_path, line: str, error: str) -> None:
    f = tmp_path / "tokens"
    _write(f, line + "\n")
    with pytest.raises(ValueError, match=error):
        auth.load_tokens(f)


def test_token_file_hot_reload_without_restart(tmp_path, caplog) -> None:
    f = tmp_path / "tokens"
    _write(f, f"ci {A}\n")
    clock = Clock()
    tf = _tf(f, clock, poll_s=2.0)
    _write(f, f"ci {B}\n")  # rotate: the old token is gone
    assert auth.find_caller(tf, A) == "ci"  # not polled yet
    clock.mono += 2.0
    assert auth.find_caller(tf, B) == "ci"
    assert auth.find_caller(tf, A) is None
    # A broken file keeps only the loaded tokens still in it, and says so (stage 3 C2).
    _write(f, f"ci {B}\nnot a token line at all\n")
    clock.mono += 2.0
    assert auth.find_caller(tf, B) == "ci"
    assert "not parsed" in caplog.text
    # An empty or deleted file revokes every static token.
    _write(f, "")
    clock.mono += 2.0
    assert auth.find_caller(tf, B) is None
    _write(f, f"ci {B}\n")
    clock.mono += 2.0
    assert auth.find_caller(tf, B) == "ci"
    f.unlink()
    clock.mono += 2.0
    assert auth.find_caller(tf, B) is None


def test_request_reload_skips_the_poll_wait(tmp_path) -> None:
    f = tmp_path / "tokens"
    _write(f, f"ci {A}\n")
    clock = Clock()
    tf = _tf(f, clock, poll_s=3600)
    _write(f, f"ci {B}\n")
    tf.request_reload()  # what the SIGHUP handler calls
    assert auth.find_caller(tf, B) == "ci"


def test_same_size_rewrite_in_one_mtime_tick_is_seen(tmp_path) -> None:
    # Coarse file times (Windows runners): a rotated token of the same length, written in the
    # same tick, leaves mtime and size unchanged. The reload must still pick it up.
    f = tmp_path / "tokens"
    f.write_text(f"ci {A}\n", encoding="utf-8")
    st = f.stat()
    clock = Clock()
    tf = _tf(f, clock, poll_s=2.0)
    f.write_text(f"ci {B}\n", encoding="utf-8")
    os.utime(f, ns=(st.st_atime_ns, st.st_mtime_ns))
    assert f.stat().st_size == st.st_size
    clock.mono += 2.0
    assert auth.find_caller(tf, B) == "ci"  # the poll path
    assert auth.find_caller(tf, A) is None
    f.write_text(f"ci {A}\n", encoding="utf-8")
    os.utime(f, ns=(st.st_atime_ns, st.st_mtime_ns))
    tf.request_reload()  # the SIGHUP path, inside one poll interval
    assert auth.find_caller(tf, A) == "ci"


def test_session_credential_identity_expiry_and_rotation() -> None:
    old, new = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    ring = keys.KeyRing(verify=[keys.public_pem(old), keys.public_pem(new)])
    tok = auth.mint_session(old, "ci", session="s-1", ttl_s=600, now=NOW)
    assert auth.verify_session(tok, ring, now=NOW + 10) == auth.Identity("ci", "s-1")
    assert auth.verify_session(tok, ring, now=NOW + 600 + auth.LEEWAY_S) is None
    assert auth.verify_session(tok, new.public_key(), now=NOW) is None  # old key retired
    no_sid = auth.mint_session(new, "ci", now=NOW)
    assert auth.verify_session(no_sid, ring, now=NOW) == auth.Identity("ci", None)
    head, body, sig = tok.split(".")
    forged = sig[:10] + ("A" if sig[10] != "A" else "B") + sig[11:]
    assert auth.verify_session(f"{head}.{body}.{forged}", ring, now=NOW) is None
    with pytest.raises(ValueError, match="TTL"):
        auth.mint_session(old, "ci", ttl_s=auth.MAX_SESSION_TTL_S + 1)
    with pytest.raises(ValueError, match="caller"):
        auth.mint_session(old, "c i")


def test_scoped_credential_is_not_a_session_credential() -> None:
    key = Ed25519PrivateKey.generate()
    scoped = mint_credential(key, "read", {})
    assert auth.verify_session(scoped, key.public_key()) is None


def test_authenticate_prefers_session_then_static(tmp_path) -> None:
    key = Ed25519PrivateKey.generate()
    f = tmp_path / "tokens"
    _write(f, f"ops {A}\n")
    tf = auth.TokenFile(f, session_keys=keys.public_pem(key))
    tok = auth.mint_session(key, "agent-7", session="s-9")
    assert auth.authenticate(tf, tok) == auth.Identity("agent-7", "s-9")
    assert auth.authenticate(tf, A) == auth.Identity("ops")
    assert auth.authenticate({A: "ops"}, tok) is None  # no session keys: not accepted
    sessions_only = auth.TokenFile(session_keys=key.public_key())
    assert bool(sessions_only) and auth.find_caller(sessions_only, tok) == "agent-7"
    with pytest.raises(ValueError, match="token file, session keys"):
        auth.TokenFile()


def test_pdp_server_rotates_tokens_without_restart(tmp_path) -> None:
    from agentsec.pdp.engine import Engine
    from agentsec.pdp.server import PdpServer
    from agentsec.sandbox.policy import Policy

    f = tmp_path / "tokens"
    _write(f, f"ci {A}\n")
    tf = auth.TokenFile(f, poll_s=0)
    engine = Engine(Policy.from_dict({"version": 2}), tmp_path / "st", profile="balanced")
    srv = PdpServer(("127.0.0.1", 0), engine, tf)
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    def status(token: str) -> int:
        conn = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=LIVE_S)
        body = json.dumps({"text": "hi"})
        conn.request("POST", "/v1/check/input", body, {"Authorization": f"Bearer {token}"})
        code = conn.getresponse().status
        conn.close()
        return code

    try:
        assert status(A) == 200
        _write(f, f"ci {B}\n")
        assert status(B) == 200
        assert status(A) == 401
    finally:
        srv.shutdown()
        srv.server_close()


def test_cli_keygen_encrypt_and_mint_session(tmp_path, monkeypatch, capsys) -> None:
    from agentsec.cli import main

    monkeypatch.delenv(keys.PASSPHRASE_ENV, raising=False)
    monkeypatch.delenv(keys.PASSPHRASE_FILE_ENV, raising=False)
    out = tmp_path / "session.key"
    assert main(["pdp", "keygen", "--out", str(out), "--encrypt"]) == 2
    monkeypatch.setenv(keys.PASSPHRASE_ENV, "pw")
    assert main(["pdp", "keygen", "--out", str(out), "--encrypt"]) == 0
    assert b"ENCRYPTED" in out.read_bytes()
    capsys.readouterr()
    assert main(["pdp", "mint-session", "--key", str(out), "--caller", "ci", "--ttl", "60"]) == 0
    token = capsys.readouterr().out.strip()
    pub = (tmp_path / "session.key.pub").read_bytes()
    assert auth.verify_session(token, pub) == auth.Identity("ci", None)


def test_cli_keygen_kms_wraps_with_context(tmp_path, monkeypatch) -> None:
    boto3 = pytest.importorskip("boto3")
    from botocore.stub import ANY, Stubber

    from agentsec.cli import main
    from agentsec.keys import kms

    client = boto3.client(
        "kms",
        region_name="us-gov-west-1",
        aws_access_key_id="testing",
        aws_secret_access_key="testing",  # noqa: S106 - stub, no network
    )
    stub = Stubber(client)
    stub.add_response(
        "encrypt",
        {"CiphertextBlob": b"CT"},
        {
            "KeyId": "alias/pdp",
            "Plaintext": ANY,
            "EncryptionContext": {"agentsec:purpose": "signing-key"},
        },
    )
    monkeypatch.setattr(kms, "client", lambda kms_client=None: client)
    out = tmp_path / "pdp.kms"
    with stub:
        assert main(["pdp", "keygen", "--out", str(out), "--kms-key-id", "alias/pdp"]) == 0
    stub.assert_no_pending_responses()
    assert out.read_text().strip() == "Q1Q="  # base64 of the stubbed ciphertext


def test_keys_doc_names_only_real_commands_and_flags() -> None:
    import re
    from pathlib import Path

    from agentsec.cli import build_parser

    doc = (Path(__file__).parents[1] / "docs" / "KEYS.md").read_text(encoding="utf-8")
    parser = build_parser()
    commands = set(re.findall(r"`agentsec ([a-z-]+(?: [a-z-]+)?)((?: --?[a-z-]+[^`]*)?)`", doc))
    assert commands
    for cmd, rest in commands:
        sub = parser
        for word in cmd.split():
            choices = next(a for a in sub._actions if a.choices).choices  # noqa: SLF001
            if word not in choices:
                break  # a positional argument, not a subcommand
            sub = choices[word]
        flags = {o for a in sub._actions for o in a.option_strings}  # noqa: SLF001
        for flag in re.findall(r"(--[a-z-]+)", rest):
            assert flag in flags, f"agentsec {cmd} has no {flag}"


def test_cli_serve_needs_tokens_or_session_key(tmp_path, capsys) -> None:
    from agentsec.cli import main

    pol = tmp_path / "p.yaml"
    pol.write_text("version: 2\n")
    assert main(["pdp", "serve", "--policy", str(pol), "--state-dir", str(tmp_path)]) == 2
    assert "--session-key" in capsys.readouterr().err
