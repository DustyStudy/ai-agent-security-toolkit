"""Regressions for the round-17 middleware detection review: type-annotated credential
declarations, triple-quoted strings, and YAML node properties and block scalars."""

from __future__ import annotations

import time

import pytest

from agentsec.middleware import AuditLogger, MemorySink
from agentsec.middleware.dlp import DEFAULT_DLP
from agentsec.middleware.redact import redact_text
from agentsec.middleware.validators import OutputGuard

_PW = "Tr0ub4dor3xyz"


def _assert_hidden(text: str, secret: str = _PW) -> None:
    for raw in (False, True):
        redacted, findings = redact_text(text, raw=raw)
        assert findings, text
        assert secret not in redacted, redacted
    assert secret not in DEFAULT_DLP.scan(text, "output").text
    result = OutputGuard.default().process(text)
    assert secret not in result.text, result.text
    assert DEFAULT_DLP.scan_args({"code": text}, "write_file").action == "block"
    sink = MemorySink()
    AuditLogger(sink).log("tool_result", result=text)
    assert secret not in str(sink.records), sink.records


@pytest.mark.parametrize(
    "text",
    [
        f'class Settings(BaseSettings):\n    db_password: str = "{_PW}"',  # pydantic
        f'    api_key: str = "{_PW}"',  # dataclass default
        f"token: Optional[str] = '{_PW}'",
        f'secret: SecretStr = "{_PW}"',
        f'password: dict[str, str] = "{_PW}"',
        f'password: str | None = "{_PW}"',
        f'const password: string = "{_PW}";',  # TypeScript
        f'const API_TOKEN: string = "{_PW}";',
        f'val password: String = "{_PW}"',  # Kotlin
        f'let password: &str = "{_PW}";',  # Rust
        f'const PASSWORD: &\'static str = "{_PW}";',
        f'var password string = "{_PW}"',  # Go
        f'const apiToken string = "{_PW}"',
        f'def connect(user: str, password: str = "{_PW}"):',
        f'password = """{_PW}"""',  # Python triple quotes
        f"password = '''{_PW}'''",
        f'db_password: str = """{_PW}"""',
        f'API_KEY = """\n{_PW}\n"""',
    ],
)
def test_typed_declarations_and_triple_quotes_are_caught(text):
    _assert_hidden(text)


@pytest.mark.parametrize(
    ("text", "kept"),
    [
        (f'const password: string = "{_PW}";', "const password: string = "),
        (f'db_password: str = "{_PW}"', "db_password: str = "),
        (f'var password string = "{_PW}"', "var password string = "),
    ],
)
def test_type_annotation_is_kept_and_value_redacted(text, kept):
    redacted, _ = redact_text(text)
    assert redacted.startswith(kept + '"[REDACTED:'), redacted


@pytest.mark.parametrize(
    "text",
    [
        "def f(token: str, x: int) -> None:",
        'if password == "x":',
        "token: str = get_token()",
    ],
)
def test_annotations_without_a_literal_are_not_credentials(text):
    assert redact_text(text)[0] == text


@pytest.mark.parametrize(
    "text",
    [
        f"stringData:\n  password: |\n    {_PW}\n",  # Kubernetes Secret
        f"stringData:\n  password: >-\n    {_PW}\n  username: admin\n",
        f"password: |2\n  {_PW}",
        f"db:\n  password: &pw {_PW}",  # anchor
        f"db:\n  password: &dbpass {_PW}",
        f"password: !!str {_PW}",  # tag
        f"password: !!binary {_PW}",
        f"api_key: !secret &k {_PW}",
        f"password: !!str |\n  {_PW}\n",
        f"stringData:\r\n  password: |\r\n    {_PW}\r\n",
    ],
)
def test_yaml_node_properties_and_block_scalars_are_caught(text):
    _assert_hidden(text)


def test_yaml_block_scalar_stops_at_the_next_key():
    text = f"stringData:\n  password: |\n    {_PW}\n    second line\n  username: admin\n"
    redacted, _ = redact_text(text)
    assert _PW not in redacted and "second line" not in redacted
    assert redacted.endswith("  username: admin\n"), redacted


@pytest.mark.parametrize(
    "text",
    [
        f"password: !{_PW}",  # a value that starts with '!', not a tag
        f"password: !{_PW} # note",
        f"password: &{_PW}",
    ],
)
def test_bang_or_ampersand_led_value_alone_is_still_the_value(text):
    assert _PW not in redact_text(text)[0]


@pytest.mark.parametrize(
    "attack",
    [
        "password: " + "!a " * 30_000,
        "password: |\n" + "  x\n" * 30_000,
        "token: " + "a" * 60 + " = " * 10_000,
        'password = """' + "a" * 100_000,
    ],
)
def test_new_forms_stay_linear(attack):
    start = time.perf_counter()
    redact_text(attack, max_scan_chars=len(attack))
    assert time.perf_counter() - start < 5.0  # generous for slow CI runners


# Round-17 follow-up review: the YAML property and typed-tail forms above.


@pytest.mark.parametrize(
    "attack",
    [
        "password: " + "!" * 40 + "x",  # exponential split of a run of '!' in the block rule
        "token: " + "!" * 40 + "x",
        "password: " + "!" * 60_000,
        "pw: !" * 12_000,  # quadratic YAML-property loop under every key (was ~50 s)
        "pw: &" * 12_000,
        "token: !a\n" * 6_000,
        "password: |\n" + "  x\n\n" * 10_000,
        "password: str = " * 4_000,
        "var password " * 5_000,
    ],
)
def test_yaml_properties_and_typed_tails_stay_linear(attack):
    start = time.perf_counter()
    redact_text(attack, max_scan_chars=len(attack))
    OutputGuard.default().process(attack)
    # Generous for slow CI runners (macOS, Python 3.11 took 2.4 s); the quadratic form took ~50 s.
    assert time.perf_counter() - start < 5.0


@pytest.mark.parametrize(
    "text",
    [
        "SELECT * FROM sessions WHERE token IS NOT NULL AND status = 'active'",
        "DELETE FROM api_key WHERE owner = 'alice'",
        "SELECT secret FROM vault WHERE name = 'prod-db'",
        'the token for this user = "abc123def"',
    ],
)
def test_words_between_key_and_equals_are_not_a_go_type(text):
    assert redact_text(text)[0] == text
    assert DEFAULT_DLP.scan_args({"sql": text}, "run_query").action != "block"


@pytest.mark.parametrize(
    "text",
    [
        f'password: bytes = b"{_PW}"',
        f'password: str = b"{_PW}"',
        f'password: str = r"{_PW}"',
        f'password: str = f"{_PW}"',
        f'password: str = u"{_PW}"',
        f'password: str = r"""{_PW}"""',
        f"const password: string = `{_PW}`;",
        f'password: SecretStr = SecretStr("{_PW}")',
        f'password: Annotated[str, Field(min_length=8)] = "{_PW}"',
        f'password?: string = "{_PW}"',
        f'password!: string = "{_PW}"',
        f"var password string = `{_PW}`",
        f"password: !!str\n  {_PW}",  # tag ends the line, plain scalar continues below
        f"password: !secret\n  {_PW}",
    ],
)
def test_typed_and_tagged_value_forms_are_caught(text):
    _assert_hidden(text)


def test_type_name_is_not_what_gets_redacted():
    redacted, _ = redact_text(f'password: bytes = b"{_PW}"')
    assert redacted == 'password: bytes = b"[REDACTED:password_assignment]"'
    redacted, _ = redact_text(f'password: SecretStr = SecretStr("{_PW}")')
    assert redacted == 'password: SecretStr = SecretStr("[REDACTED:password_assignment]")'


@pytest.mark.parametrize(
    "text",
    [
        f"db:\n  password: !{_PW}\n  user: admin",  # next line is a sibling key
        f"items:\n  password: !{_PW}\n  - x",
    ],
)
def test_bang_value_before_a_sibling_line_is_still_the_value(text):
    assert _PW not in redact_text(text)[0]


def test_yaml_block_scalar_spans_blank_lines():
    text = f"password: |\n    {_PW}\n\n    rest{_PW}\nuser: admin\n"
    redacted, _ = redact_text(text)
    assert _PW not in redacted, redacted
    assert redacted.endswith("\nuser: admin\n"), redacted
