"""Redaction rules, tables and DLP after the Dec 25 review: inputs that took exponential or
quadratic time, credential names and layouts the rules did not read, and allowlist patterns."""

from __future__ import annotations

import itertools
from datetime import date, timedelta

import pytest

from agentsec.gateway import holdback
from agentsec.gateway.holdback import Holdback
from agentsec.middleware import dlp
from agentsec.middleware.audit import credential_key
from agentsec.middleware.cancel import Cancelled
from agentsec.middleware.dlp import DEFAULT_DLP
from agentsec.middleware.redact import find_sensitive, redact_text, tables
from agentsec.middleware.validators import OutputGuard
from tests.timing import cpu_budget

CAP = 200_000
S = "Zq9v" + "Tmx4kLw7"
PW = "pass" + "word"
SECRET = "sec" + "ret"


def caught(text: str) -> bool:
    """Both readers cut the value: the text rules and the default DLP policy."""
    return S not in redact_text(text)[0] and S not in DEFAULT_DLP.scan(text, "tool_results").text


# --- Time: every shape up to the scan cap ---------------------------------------------------------


def _fill(unit: str, head: str = "", size: int = CAP) -> str:
    return (head + unit * (size // len(unit) + 1))[:size]


_WRAPPED = {
    "option then assignment": " -a A=1",
    "option then wrapper word": " -a env",
    "option then number": " -a 5",
    "bare options": " -a",
    "long options": " --a",
}

SLOW = {
    "40 blank lines in a block": f"{PW}: |\n  a" + "\n  " * 40 + "\nx",
    "blank lines to the cap": _fill("\n  ", f"{PW}: |\n  a"),
    "blank lines of mixed width": _fill("\n   \n  ", f"{PW}: |\n  a"),
    "many short blocks": _fill(f"{PW}: |\n  a\n  \n  \n"),
    "wide markdown header": "|"
    + f" {PW} |" * 3000
    + "\n|"
    + "---|" * 3000
    + "\n"
    + _fill("|a", size=150_000),
    "wide csv header": ",".join([PW] * 4000) + "\n" + ",".join(["é1"] * 40_000),
    # One extra cell: every window is short, and each row reads as one reference.
    "references over many columns": ",".join([PW] * 60)
    + "\n"
    + _fill("{{" + "é1," * 60 + "x}}\n", size=190_000),
    "box drawing": _fill("│é", f"│ {PW} │\n"),
    "if conditions": _fill(f"if {PW}1:\n raise\n"),
    "wide html header": "<table><tr>"
    + f"<th>{PW}</th>" * 2000
    + "</tr>"
    + "<tr><td>ab</td></tr>" * 7000,
    "psql records": _fill(f"-[ RECORD 1 ]-\n{PW} | ab\n"),
    "psql record headers": _fill("-[ RECORD 1 ]-\n"),
    "numbered names": _fill(f"{PW}1"),
    "credential names": _fill("credential="),
    "pins": _fill('"pin": 4821'),
    **{
        f"wrappers, {name}": "\n".join(["sudo" + (arg * 8 + " sudo") * 4 + arg * 8 + " x"] * 30)
        for name, arg in _WRAPPED.items()
    },
    **{
        f"wrappers to the cap, {name}": _fill("sudo" + (arg * 8 + " sudo") * 3 + arg * 8 + " x\n")
        for name, arg in _WRAPPED.items()
    },
}


@pytest.mark.parametrize("name", SLOW)
def test_adversarial_text_is_scanned_in_bounded_time(name: str) -> None:
    text = SLOW[name]
    assert len(text) <= CAP
    with cpu_budget(10, name):
        redact_text(text)
        DEFAULT_DLP.scan(text, "tool_results")


@pytest.mark.parametrize("arg", _WRAPPED.values(), ids=_WRAPPED)
def test_wrapper_arguments_have_one_reading_without_the_prefilter(arg: str) -> None:
    # The prefilter skips a text with no command name in it, so end on one that fails.
    line = "sudo" + (arg * 8 + " sudo") * 3 + arg * 8 + " mysqladmin -p"
    with cpu_budget(5, "wrapper arguments"):
        find_sensitive("\n".join([line] * 20))


@pytest.mark.parametrize(
    "text",
    [
        f"user,{PW}\n" + "a,b\n" * 50,
        f"<table><tr><th>{PW}</th></tr>" + "<tr><td>a</td></tr>" * 50,
        f"-[ RECORD 1 ]-\n{PW} | a\n" + "id | a\n" * 50,
    ],
    ids=["csv", "html", "psql"],
)
def test_a_cancelled_request_stops_inside_a_table(monkeypatch, text: str) -> None:
    calls = itertools.count()

    def stop() -> None:
        if next(calls) == 10:
            raise Cancelled

    monkeypatch.setattr(tables, "checkpoint", stop)
    with pytest.raises(Cancelled):
        list(tables._table_findings(text))


# --- What the rewritten rules must still read -----------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        f"{PW}: |\n  {S}\n",
        f"{PW}: |\n  first\n\n  \n  {S}\n",
        f"{PW}: |\n  first\r\n\r\n  {S}\r\nuser: x\r\n",
        f"{PW}: |\n  first\n  \u00a0\n  {S}\n",  # a no-break space is not a blank line
        f"{PW}: |\n  first\n  \x0c\n  {S}\n",
        f"- value: |\n    {S}\n" + "\n" * 20 + f"  name: DB_{PW.upper()}\n",
    ],
)
def test_block_scalar_values_are_still_cut(text: str) -> None:
    assert S not in redact_text(text)[0]


@pytest.mark.parametrize(
    "wrapper",
    [
        "",
        "sudo -u root",
        "sudo -E",
        "sudo -n -u 0",
        "sudo -u root -- env A=b",
        "nice -n 5",
        "nice -5",
        "timeout 5",
        "timeout -s 9 5",
        "timeout -k 5 10",
        "env -i A=1",
        "env -u X A=1 B=2",
        "sudo -E -u root timeout 5",
        "xargs -n 1",
        "docker exec -it db",
        "ssh -p 22 host",
    ],
)
def test_a_wrapped_command_still_loses_its_password(wrapper: str) -> None:
    assert S not in redact_text(f"{wrapper} mysqladmin -u root -p{S} status".strip())[0]


# --- Names ----------------------------------------------------------------------------------------

NAMES = [
    f"{PW}1",
    f"{PW}_2",
    f"POSTGRES_{PW.upper()}2",
    "passwd2",
    "PWD_1",
    "passphrase_01",
    "API_KEY_2",
    "apiKey2",
    "datadog.api.key",
    "AWS_SECRET_KEY_1",
    "private_key_1",
    "access_token_2",
    f"CLIENT_{SECRET.upper()}_2",
    "credential",
    "db_credential",
    "LICENSE_KEY",
    "licenseKey",
    "WECHAT_APPSECRET",
    "app_secret",
    f"{PW}2024",
    "API_KEY_2024",
    f"{PW.upper()}__2",
    "credential1",
    "credential_1",
    "dbCredential1",
    "credentials2",
    "session_token2",
    "sessionToken2",
    "id_token_1",
    "bearer_token_2",
    "github_token_2",
    "user_token_2",
    "license.key",
    "licence_key",
]
# Names the audit log reads as credentials and the text rules do not: alone, the word is
# common in prose and test output, and consumer keys are public halves.
KEY_RULE_ONLY = ["token1", "token_2", "auth1", "consumerKey"]


@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize("form", ["{}={}", "{}: {}", '{{"{}": "{}"}}', "export {}='{}'"])
def test_numbered_and_other_credential_names(name: str, form: str) -> None:
    assert caught(form.format(name, S))
    assert credential_key(name) is not None  # the audit log's key rule agrees


@pytest.mark.parametrize("name", KEY_RULE_ONLY)
def test_names_only_the_key_rule_reads(name: str) -> None:
    text = f'{{"{name}": "{S}"}}'
    assert credential_key(name) is not None
    assert redact_text(text)[0] == text


@pytest.mark.parametrize(
    "text",
    [
        f"{PW}: x9qLicenseKey",
        "token:=tr0ubl3Credential",
        "$pass : tr0ubl3Credential",
        f"{PW}: credential",
        f"{PW}: xk9appsecret",
        f"{PW}: z9.api.key",
        '- pwd=license-key, "a": 1}',
        "credentials: managed-identity",
    ],
)
def test_a_value_that_ends_in_a_new_key_name_is_still_cut(text: str) -> None:
    value = text.replace(',"', " ").split(",")[0].split()[-1].split("=")[-1]
    assert value not in redact_text(text)[0]
    assert value not in DEFAULT_DLP.scan(text, "tool_results").text


@pytest.mark.parametrize(
    "text",
    [
        f"credential: {S}",
        f"credential: {S}Credential",
        f"credential: Token{S}credential",
        f"credential: MyCredential-{S}",
        f"CREDENTIAL={S}",
        f"license_key: MIT-{S}",
        f"license_key: Apache-2.0-{S}",
        f"{PW}2={S}",
        f"if x:\n    {PW}1: {S}",
        f"if {PW}1: return{S}",
    ],
)
def test_the_exceptions_for_new_names_do_not_hide_a_value(text: str) -> None:
    assert caught(text)


@pytest.mark.parametrize("header", [f"user,old_{PW},new_{PW}", "user,access_token,refresh_token"])
@pytest.mark.parametrize("sep", [",", ";", "\t", "|"])
@pytest.mark.parametrize(
    "row",
    [
        f"bob,$(x9,{S},y",
        f"bob,$(x9,{S},y)",
        f"bob,{{{{x9,{S},y}}}}",
        f"bob,{{{{x9,y,{S}}}}}",
        f"bob,{{{{x9,$({S},y}}}}",
        f"bob,{{{{x9,$(y,{S}}}}}",
        f"bob,x9,$({S},y",
        f"bob,$(x9,y,{S}",
        f"bob,{{{{x9,y,z,$({S}}}}}",
        f"bob,$(x9,,{S},y",
        f"bob,,,{S}",
    ],
)
def test_a_reference_does_not_clear_a_row_of_several_credentials(
    header: str, sep: str, row: str
) -> None:
    assert caught(f"{header}\n{row}".replace(",", sep))


def test_one_reference_in_one_credential_column_is_left_alone() -> None:
    text = f"user,{PW}\nbob,$(cat a,b)"
    assert redact_text(text)[0] == text


@pytest.mark.parametrize(
    "text",
    [
        f"user,credential\nbob,{S}",
        f"| user | Credentials |\n|---|---|\n| bob | {S} |",
        f"<table><tr><th>credential</th></tr><tr><td>{S}</td></tr></table>",
        f"user,session_token\nbob,{S}",
        f"user,license.key\nbob,{S}",
        f"user,{PW}2024\nbob,{S}",
        f"-[ RECORD 1 ]-\ncredential | {S}",
    ],
)
def test_more_table_headers(text: str) -> None:
    assert caught(text)


@pytest.mark.parametrize(
    "text",
    [
        "| Credential | Used by |\n|---|---|\n| GitHub token | CI |\n| see vault | ops |",
        "| Service | Credentials |\n|---|---|\n| AWS | GitHub OIDC role |",
        "├── src\n│   ├── app.py\n│   └── util.py\n└── README.md",
        "│ Build finished │\n│ 3 warnings │",
    ],
)
def test_tables_of_names_and_box_drawings_are_left_alone(text: str) -> None:
    assert redact_text(text)[0] == text


@pytest.mark.parametrize(
    "text",
    [
        f'{{"name": "DB_{PW.upper()}2", "value": "{S}"}}',
        f"- name: API_KEY_2\n  value: {S}",
        f"username,{PW}1\nbob,{S}",
        f"| user | {PW}2 |\n|---|---|\n| bob | {S} |",
        f"<table><tr><th>api_key_2</th></tr><tr><td>{S}</td></tr></table>",
        f"{PW}2: |\n  {S}\n",
    ],
)
def test_numbered_names_in_other_layouts(text: str) -> None:
    assert caught(text)


@pytest.mark.parametrize(
    "text",
    [
        "credential=credential",
        "SecretClient(vault_url=url, credential=credential)",
        "def f(self, credential: TokenCredential) -> None:",
        "credential = DefaultAzureCredential()",
        "credential.helper=store",
        "credentials: include",
        "form.password1 = data.password1",
        "User(password1=password1, password2=password2)",
        "password2 = self.cleaned_data.get('password2')",
        "api_key_2 = os.environ['API_KEY_2']",
        "pass1: ok",
        "token1: hello",
        "test_pass2: passed",
        "Access key 1: Active",
        "max_tokens: 1024",
        "hasPassword1: false",
        '{"pin": 17}',
        '{"pin": "GPIO17"}',
        '{"maxToken": 1024}',
        "X-Goog-Credential=svc%40p.iam.gserviceaccount.com%2F20260101%2Fauto%2Fstorage",
        "psql -x | grep password | head",
        f"if {PW}1 != {PW}2:\n    raise ValidationError(x)",
        f"if {PW}1 != {PW}2: return False",
        f"{PW}2 = {PW}1",
        f"setState({{ {PW}1: value }})",
        f"{PW}1: event.target.value",
        "license_key: Apache-2.0",
        "license-key: apache-2.0",
        "license_key: " + "GPL-3.0-or-later",  # split: Gitleaks reads it as a key
        "license_key: mit-license",
        "licenseKey: config.licenseKey",
        "credential=creds",
        "credential=self.cred,",
        "BlobServiceClient(url, credential=azure_cred)",
        "credential: Credentials",
        "credential: managed-identity",
        "Credential: Certified Nurse",
        "| Credential | Description |",
        "token1: hello, token_2: world",
        "next_token_2: abcd1234",
    ],
)
def test_ordinary_text_is_left_alone(text: str) -> None:
    assert redact_text(text)[0] == text


# --- PINs -----------------------------------------------------------------------------------------


@pytest.mark.parametrize("text", ['{"pin": 4821}', '{"pin":4821,"a":1}', '[{"user_pin": 482913}]'])
def test_a_pin_written_as_a_json_number_is_cut(text: str) -> None:
    out = redact_text(text)[0]
    assert "4821" not in out and "482913" not in out


@pytest.mark.parametrize(
    "args", [{"pin": 482913}, {"user_pin": 4821}, {"pin": [4821]}, {"auth": {"pin": 4821}}]
)
def test_a_numeric_pin_argument_is_blocked(args: dict[str, object]) -> None:
    assert DEFAULT_DLP.scan_args(args, "t").action == "block"


@pytest.mark.parametrize(
    "args", [{"pin": 17}, {"pin": True}, {"pin": None}, {"pin": {"row": 1024}}, {"maxToken": 1024}]
)
def test_other_numbers_are_not_pins(args: dict[str, object]) -> None:
    assert DEFAULT_DLP.scan_args(args, "t").action is None


# --- psql expanded output -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        f"-[ RECORD 1 ]-+---\nid       | 1\n{PW} | {S}\n",
        f"-[ RECORD 12 ]\r\n{SECRET} | {S}\r\n(1 row)",
        f"-[ RECORD 1 ]-\n{PW} | a b|{S}\nid | 4\n",
        f"+-[ RECORD 1 ]-+----+\n| {PW} | {S} |\n+----+----+",
        f"-[ RECORD 1 ]-\nnote | a+\n     | b\n{PW} | a+\n     | {S}\n",
        f"-[ RECORD 1 ]-\nid | 1\n-[ RECORD 2 ]-\napi_key | {S}",
        # Unicode line style: expanded with border 1 and 2, then aligned.
        f"─[ RECORD 1 ]─┬───\nid       │ 1\n{PW} │ {S}\n",
        f"╔═[ RECORD 1 ]═╤════╗\n║ {PW} │ {S} ║\n╚════╧════╝",
        f" user │ {PW} \n──────┼──────\n bob  │ {S}\n",
        f"┏━━━━━┳━━━━━┓\n┃ user ┃ {PW} ┃\n┡━━━━━╇━━━━━┩\n│ bob │ {S} │\n└─────┴─────┘",
    ],
)
def test_psql_expanded_output(text: str) -> None:
    assert caught(text)


def test_a_psql_record_ends_where_its_rows_do() -> None:
    text = "-[ RECORD 1 ]-\nid | 4\n\nplain | text | here\nname | bob"
    assert redact_text(text)[0] == text


def test_holdback_keeps_a_psql_record_together() -> None:
    assert holdback._credential_header("-[ RECORD 1 ]---+----", "")
    assert holdback._loose_header("-[ RECORD 1 ]" + "-" * 5000)
    assert not holdback._credential_header("- [x] record 1", "")


def _released(text: str, hold: int, size: int) -> str:
    stream = Holdback(OutputGuard.default(), hold)
    return "".join(stream.feed(text[i : i + size]) for i in range(0, len(text), size))


PROSE = "lorem ipsum dolor sit amet "


@pytest.mark.parametrize("dashes", [1500, 6000])
@pytest.mark.parametrize("hold", [64, 256])
@pytest.mark.parametrize(
    "rule", ["-[ RECORD 1 ]-+-", "+-[ RECORD 1 ]-+-", "─[ RECORD 1 ]─┬─"], ids=ascii
)
def test_a_record_rule_wider_than_the_window_holds_its_rows(
    dashes: int, hold: int, rule: str
) -> None:
    record = f"{rule}{rule[-1] * dashes}\nid | 1\n{PW} | {S}\n"
    text = PROSE * 6 + "\n" + record + PROSE * 40
    assert S not in redact_text(text)[0]
    for size in (1, 4, 7):
        assert S not in _released(text, hold, size), size


@pytest.mark.parametrize("sep", [",", "|"])
def test_a_wide_header_holds_the_row_that_arrives_with_its_end(sep: str) -> None:
    names = [PW, *(f"column_{i}" for i in range(150))]
    table = sep.join(names) + "\n" + sep.join([S, *("x" for _ in names[1:])]) + "\n"
    text = PROSE * 6 + "\n" + table + PROSE * 40
    assert S not in redact_text(text)[0]
    for size in (1, 4, 7):
        assert S not in _released(text, 64, size), size


@pytest.mark.parametrize("name", ["api_key", "credential", *NAMES])
@pytest.mark.parametrize("tags", ["<dl><dt>{}</dt><dd>{}</dd></dl>", "<td>{}</td><td>{}</td>"])
def test_a_long_value_in_an_open_html_cell_is_held(name: str, tags: str) -> None:
    text = PROSE * 6 + "\n" + tags.format(name, S * 60) + PROSE * 40
    assert S not in redact_text(text)[0]
    for size in (1, 7):
        assert S not in _released(text, 256, size)


# --- Allowlist patterns ---------------------------------------------------------------------------


def _allow(pattern: str) -> dlp.AllowEntry:
    today = date.today()
    entry = {
        "id": "a",
        "reason": "r",
        "owner": "o",
        "expires": today + timedelta(30),
        "kinds": ["email"],
        "match": {"pattern": pattern},
    }
    return dlp._allow_entry(entry, 0, today, dict(dlp.CATEGORY_OF))


@pytest.mark.parametrize(
    "pattern",
    [
        r"(\w+\.?)+@corp\.example\.org",
        r"staff-(\w+\.?)+@corp\.example\.org",  # slow only after its prefix
        r"(?:a|b|ab)+@corp\.example\.org",  # slow only on its last branch
        r"(?:g1|g1g|g)+@corp\.example\.org",  # the parser factors the "g" out of the branches
        r"(?:g1g?|g)+@corp\.example\.org",
        r"(?:ha|hah|ah)+@corp\.example\.org",
        r"(?:a|ab|bc|c)+@corp\.example\.org",  # slow only on two alternatives in a row
    ],
)
def test_a_catastrophic_allow_pattern_is_a_config_error(pattern: str) -> None:
    with pytest.raises(dlp.DlpConfigError, match=r"allow\[0\]\.match\.pattern takes over 50 ms"):
        _allow(pattern)


def test_an_allow_pattern_over_the_length_cap_is_a_config_error() -> None:
    with pytest.raises(dlp.DlpConfigError, match="longer than 512"):
        _allow("a" * 513)


@pytest.mark.parametrize(
    ("pattern", "value"),
    [
        (r"[a-z.]+@corp\.example\.org", "jo.doe@corp.example.org"),
        (r"[\w.+-]+@corp\.com", "a+b@corp.com"),
        (r".*@corp\.com", "a@corp.com"),
        (r"[^@]+@(?:[a-z0-9-]+\.)*corp\.com", "a@eu.west.corp.com"),
        (r"\d{3}-\d{2}-\d{4}", "123-45-6789"),
    ],
)
def test_an_ordinary_allow_pattern_loads_and_matches(pattern: str, value: str) -> None:
    assert _allow(pattern).matches(value, "email", "output", None, date.today(), b"")


def test_one_scan_spends_a_bounded_time_on_allow_patterns(monkeypatch) -> None:
    policy = dlp.DlpPolicy(allow=(_allow(r"[a-z0-9]+@corp\.example\.org"),))
    text = " ".join(f"u{i}@corp.example.org" for i in range(20))
    assert {m.action for m in policy.scan(text, "output").matches} == {"allowed"}
    clock = itertools.count(step=0.25)  # each match takes 0.25 s of CPU time
    monkeypatch.setattr(dlp.time, "thread_time", lambda: next(clock))
    actions = [m.action for m in policy.scan(text, "output").matches]
    assert actions == ["allowed"] * 5 + ["monitor"] * 15
    # One tool call is one budget, however many strings it has.
    args = [f"u{i}@corp.example.org" for i in range(20)]
    actions = [m.action for m in policy.scan_args(args, "t").matches]
    assert actions == ["allowed"] * 5 + ["monitor"] * 15


def test_a_value_longer_than_the_timed_input_is_not_allowed() -> None:
    entry, tail = _allow(r".*@corp\.com"), "@corp.com"
    for size, allowed in (
        (dlp.MAX_ALLOW_VALUE_CHARS, True),
        (dlp.MAX_ALLOW_VALUE_CHARS + 1, False),
    ):
        value = "a" * (size - len(tail)) + tail
        assert entry.matches(value, "email", "output", None, date.today(), b"") is allowed
