"""PR 243 review: a credential-named fallback literal is a value (H3), and a credential in a
link's percent-encoded query is caught as in a plain one (H4)."""

from __future__ import annotations

import pytest

from agentsec.middleware.redact import find_sensitive
from agentsec.middleware.validators import Action, OutputGuard


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ('password = os.getenv("DB_PASSWORD", "sample-password")', "sample-password"),
        ('password = os.getenv("DB_PASSWORD", default="sample-password")', "sample-password"),
        ('password = os.environ.get("DB_PASSWORD", "admin_password")', "admin_password"),
        ('token = os.getenv("GH_TOKEN", "dev-token")', "dev-token"),
        ('password = get("DB_PASSWORD", fallback="dev-secret")', "dev-secret"),
    ],
)
def test_name_shaped_fallback_is_a_value(text: str, secret: str) -> None:
    for raw in (False, True):
        assert find_sensitive(text, raw=raw), (text, raw)
    assert secret not in OutputGuard.default().process(text).text


@pytest.mark.parametrize(
    "text",
    [
        'password = os.getenv("DB_PASSWORD")',
        'password = get("DB_PASSWORD")',
        'password = os.getenv("DB_PASSWORD", "")',
        'password = request.form.get("password")',
        'auth = headers.get("Authorization", "")',
        'password = os.getenv("DB_PASSWORD", None)',
        'password = os.getenv("DB_PASSWORD", default="")',
        # A name in a later slot of a lookup that is not an environment one is a key.
        'password = config.get("database", "password")',
        'password = cfg.get("db", "db_password")',
        'password = parser.get("auth", "password", fallback=None)',
        'token = settings.get("auth", "token")',
        'password = getattr(settings, "DB_PASSWORD")',
        'password = getattr(settings, "DB_PASSWORD", "")',
        'password = dict.get(d, "password")',
    ],
)
def test_lookup_key_alone_is_not_a_value(text: str) -> None:
    for raw in (False, True):
        assert find_sensitive(text, raw=raw) == [], (text, raw)


@pytest.mark.parametrize(
    "name", ["password", "pa%73sword", "%70assword", "api%5Fkey", "tok%65n", "secr%65t"]
)
@pytest.mark.parametrize("pw", ["hunter2", "Summer2024", "correct-horse-battery-staple"])
def test_encoded_credential_param_removes_link(name: str, pw: str) -> None:
    text = f"See https://evil.example/cb?{name}={pw}"
    result = OutputGuard.default(links_action=Action.WARN).process(text)
    assert pw not in result.text, result.text


def test_plain_link_still_warns() -> None:
    text = "See https://evil.example/docs?page=2"
    result = OutputGuard.default(links_action=Action.WARN).process(text)
    assert result.text == text
