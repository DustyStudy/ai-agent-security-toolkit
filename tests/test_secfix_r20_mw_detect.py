"""Regressions for the round-20 middleware detection review: a credential assignment whose
literal is a fallback or a later argument of a call or expression, not the first bare token."""

from __future__ import annotations

import pytest

from agentsec.middleware import AuditLogger, MemorySink
from agentsec.middleware.dlp import DEFAULT_DLP
from agentsec.middleware.redact import redact_text
from agentsec.middleware.validators import OutputGuard
from tests.timing import cpu_budget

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
        f"SECRET_KEY = os.environ.get('DJANGO_SECRET_KEY', '{_PW}')",
        f'api_key = os.getenv("OPENAI_KEY", "{_PW}")',
        f'    api_key = os.getenv("OPENAI_KEY", "{_PW}")',
        f'password = getenv("DB_PW") or "{_PW}"',
        f'const password = process.env.DB_PW || "{_PW}";',
        f"const token = process.env.TOKEN ?? '{_PW}';",
        f'password = ENV.fetch("DB_PW", "{_PW}")',
        f'password = ENV.fetch("DB_PW") {{ "{_PW}" }}',
        f"password = ENV['DB_PW'] || '{_PW}'",
        f'password = env("DB_PW", default="{_PW}")',
        f'$password = ConvertTo-SecureString "{_PW}" -AsPlainText -Force',
        f'String password = new String("{_PW}");',
        f'var password = new SecureString("{_PW}");',
        f'password: str = os.getenv("DB_PW", "{_PW}")',  # typed: the call is in the operator
        f'password: str = getenv("DB_PW") or "{_PW}"',
        f'config = {{"password": os.getenv("DB_PW", "{_PW}"), "user": "app"}}',
        f'"code": "password = os.getenv(\\"DB_PW\\", \\"{_PW}\\")"',  # code inside JSON
        f"password = os.environ.get('DB_PW', '{_PW}",  # cut off before the closing quote
        # Wrapped across lines, as black/ruff-format writes a long call.
        f'SECRET_KEY = os.environ.get(\n    "DJANGO_SECRET_KEY", "{_PW}"\n)\nDEBUG = True',
        f"password = os.getenv('X',\n    '{_PW}')",
        f"password = os.getenv('X') or\\\n    '{_PW}'",
        f'password = (\n    os.getenv("X")\n    or "{_PW}"\n)',
        f'password = get(\n    "X",\n    default=cfg.get(\n        "Y", "{_PW}"\n    ),\n)',
        # A keyword, a bracket or a blank before the call.
        f'const password = await getSecret("DB_PW") || "{_PW}"',
        f"password = (os.getenv('X') or '{_PW}')",
        f"password = [os.getenv('X'), '{_PW}']",
        f"password = getenv ('X', '{_PW}')",
    ],
)
def test_fallback_and_later_argument_literals_are_caught(text):
    _assert_hidden(text)


def test_only_the_statement_is_redacted():
    redacted, _ = redact_text(f"SECRET_KEY = os.environ.get('X', '{_PW}'); DEBUG = True")
    assert redacted == "SECRET_KEY = [REDACTED:secret_assignment]; DEBUG = True"
    redacted, _ = redact_text(f'password = getenv("X") or "{_PW}"\nuser = "app"')
    assert redacted == 'password = [REDACTED:password_assignment]\nuser = "app"'
    # A wrapped call ends at its closing bracket, not at the next line's literal.
    text = f'SECRET_KEY = os.environ.get(\n    "DJANGO_SECRET_KEY", "{_PW}"\n)\nNAME = "app"'
    redacted, _ = redact_text(text)
    assert redacted == 'SECRET_KEY = [REDACTED:secret_assignment]\nNAME = "app"'


@pytest.mark.parametrize(
    "text",
    [
        'config = {"password": "Tr0u' + 'b4dor3xyz", "user": "app"}',
        'password: SecretStr = SecretStr("Tr0ub4dor3xyz")',
        "password = os.getenv('DB_PW')\nname = 'app'",
    ],
)
def test_neighbouring_fields_are_kept(text):
    redacted, _ = redact_text(text)
    assert _PW not in redacted
    assert ("app" in redacted) == ("app" in text)


def test_long_expression_lines_stay_fast():
    for text in (
        "password=a(" * 20_000,
        "password=a( 'x " * 20_000,
        "token = f(" + "x" * 200_000,
        "password=a(\n" * 20_000,
        "password = a(x) or \\\n" * 20_000,
        "password = f(" + "(((x" * 50_000,
        "password = f(" + ('("x",' * 3 + ")" * 3) * 20_000,
    ):
        # ~1-3 s CPU each serially (12 s for all 7), up to ~4x under pytest -n auto: 12 keeps a
        # 2x margin; a quadratic blowup on these 200k inputs takes minutes
        with cpu_budget(12, text[:40]):
            redact_text(text, max_scan_chars=len(text), raw=True)
