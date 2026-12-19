"""Dec 18 Lane A pass 5: common secret shapes that leaked bare (a log line, a positional call
argument, a URL, a header in a curl command) from redaction, DLP and the audit log."""

from __future__ import annotations

import json
import random
import string
import time

import pytest

from agentsec.middleware.audit import AuditLogger, MemorySink
from agentsec.middleware.dlp import DlpPolicy
from agentsec.middleware.redact import find_sensitive, redact_text

_R = random.Random(18)


def _rand(n: int, chars: str = string.ascii_letters + string.digits) -> str:
    # A digit, an upper and a lower letter first, as a random token body has.
    return "7Qk" + "".join(_R.choice(chars) for _ in range(n - 3))


HEX = "0123456789abcdef"
TOKENS = {
    "groq": "gs" + "k_" + _rand(52),
    "groq_48": "gs" + "k_" + _rand(48),  # Codex review: Groq bodies of 48 too
    "flyio": "Fly" + "V1 fm2_" + _rand(80) + "==",  # Codex review: current Fly.io form
    "docker": "dckr" + "_pat_" + _rand(27),
    "xai": "xa" + "i-" + _rand(80),
    "perplexity": "pp" + "lx-" + _rand(48),
    "replicate": "r" + "8_" + _rand(37),
    "langsmith": "lsv" + "2_pt_" + "".join(_R.choice(HEX) for _ in range(32)) + "_" + "ab12cd34ef",
    "pinecone": "pc" + "sk_" + "4kQ9z_" + _rand(60),
    "tavily": "tv" + "ly-dev-" + _rand(32),
    "postman": "PM" + "AK-" + "a1" * 12 + "-" + "b2" * 17,
    "notion": "nt" + "n_" + "12345678901" + _rand(35),
    "neon": "na" + "pi_" + "".join(_R.choice(HEX) for _ in range(64)),
    "alibaba_id": "LT" + "AI" + _rand(20),
    "telegram": "1234567" + "89:AA" + _rand(33, string.ascii_letters + string.digits + "_-"),
    # The first part is the base64 of the bot's numeric id.
    "discord_bot": "MTIzNDU2" + "Nzg5MDEyMzQ1Njc4" + "." + "GxYz12" + "." + _rand(38),
    "entra_secret": "ab" + "c8Q~" + _rand(34),
    "cloudflare_origin": "v1" + ".0-" + "ab" * 12 + "-" + "cd" * 73,
}


@pytest.mark.parametrize("name", sorted(TOKENS))
@pytest.mark.parametrize(
    "shape",
    [
        "2026-12-18 INFO starting with key {t} ok",
        "client = Client('{t}', timeout=5)",
        "raise AuthError('invalid key {t}')",
    ],
)
def test_bare_token_is_found(name: str, shape: str) -> None:
    token = TOKENS[name]
    text = shape.format(t=token)
    assert token not in redact_text(text)[0], name
    assert DlpPolicy().scan_args({"x": text}, "tool").blocked


def test_discord_webhook_and_telegram_url() -> None:
    hook = (
        "https://discord.com/api/web"
        + "hooks/1234567890123/"
        + _rand(68, string.ascii_letters + "_-0123456789")
    )
    tg = "https://api.telegram.org/bot" + TOKENS["telegram"] + "/getMe"
    long_hook = hook + "more"  # Codex review: a longer token is redacted whole
    for url in (hook, tg, long_hook):
        out = redact_text("curl " + url)[0]
        assert url not in out and "[REDACTED" in out
        assert DlpPolicy().scan_args({"url": url}, "http").blocked


@pytest.mark.parametrize(
    "text",
    [
        'curl -H "Ocp-Apim-Subscription-Key: '
        + "9f3c1a7e52bd"
        + '4c08a6e17d930b5fe2c4" https://x.azure-api.net/o',
        'curl -H "x-functions-key: '
        + "9f3c1a7e52bd"
        + '4c08a6e17d930b5fe2c4" https://fn.azurewebsites.net/api/r',
        "https://d1.cloudfront.net/a.mp4?Expires=1766000000&Signature="
        + "Ab3dEf" * 10
        + "&Key-Pair-Id=K2ABCDEF",
        "https://b.s3.amazonaws.com/k?X-Amz-Date=20261218T000000Z&X-Amz-Signature=" + "ab12" * 16,
        "https://storage.googleapis.com/b/o?X-Goog-Date=20261218&X-Goog-Signature=" + "cd34" * 32,
        "ssh-keygen -t ed25519 -N 'Zq8vK3mP!x7Lw' -f deploy_key",
    ],
)
def test_named_credentials_in_text_and_audit(text: str) -> None:
    out = redact_text(text)[0]
    assert "[REDACTED" in out
    sink = MemorySink()
    AuditLogger(sink).log("tool_call", tool="Bash", arguments={"command": text})
    written = json.dumps(sink.records[-1])
    for secret in ("4c08a6e17d930b5fe2c4", "Ab3dEf" * 10, "ab12" * 16, "cd34" * 32, "Zq8vK3mP"):
        assert secret not in written


@pytest.mark.parametrize(
    "text",
    ['{"social_security_number": "521437781"}', "socialSecurityNumber: 521437781"],
)
def test_ssn_behind_joined_key_names(text: str) -> None:
    assert "521437781" not in redact_text(text)[0]


@pytest.mark.parametrize(
    "text",
    [
        "Microsoft.Extensions.Logging.Abstractions",
        "The meeting is at 12345678:AAbc in room 4",
        "patternMatcher.compile(regexString)",
        "NodeJS.Timeout.unref and Object.keys.length",
        "q = 'abc1Q~short'",
        "SKIP_THIS_LINE_FOR_NOW and LTAI is a word",
        '{"socialSecurity": true, "tin": "none"}',
        # Codex review: an id and a hex hash, a dotted build name.
        "run 12345678:AAabcdef0123456789abcdef0123456789a done",
        "MyAppRelease20261218BuildA.Logger.0123456789abcdef0123456789abcdef",
    ],
)
def test_no_false_positive(text: str) -> None:
    assert not [f for f in find_sensitive(text) if f.category == "secret"]


# Opus re-attack: a later command's flag is no passphrase; function keys and billing ids are
# no credential; a query template is no signature.
@pytest.mark.parametrize(
    "text",
    [
        'ssh-keygen -R "[localhost]:2222"; scp -P 2222 f host:',
        "ssh-keygen -R gitlab.local && sftp -P 2200 admin@gitlab.local",
        "ssh-keygen -R bastion; ssh -f -N deploy@bastion.example.com",
        "ssh-keygen -lf key.pub | grep -P 'SHA256:x'",
        "sqlcmd -S db -Q x; scp -P 2222 f host:",
        "const functionKey = e.key;",
        "function_key = event.keyCode",
        "user.subscription_key = subscription.id",
        "url = base + '?signature={signature}'",
        "?signature=RSA-SHA256",
    ],
)
def test_reattack_no_false_positive(text: str) -> None:
    assert not [f for f in find_sensitive(text) if f.category == "secret"], text


def test_ssh_keygen_change_passphrase_redacts_both() -> None:
    out = redact_text("ssh-keygen -p -f k -P 'Old8pass!x' -N 'New9pass!y'")[0]
    assert "Old8pass" not in out and "New9pass" not in out


def test_versioned_discord_webhook() -> None:
    url = "https://discord.com/api/v10/web" + "hooks/123456789012345678/" + _rand(68)
    assert url not in redact_text(url)[0]


def test_new_rules_stay_linear() -> None:
    for chunk in ("M" + "a1" * 12 + ".", "123456789:AA", "abc1Q~", "pat" + "a" * 14 + ".", "EAAA1"):
        text = chunk * (150_000 // len(chunk))
        start = time.process_time()
        find_sensitive(text)
        assert time.process_time() - start < 5, chunk
