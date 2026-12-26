"""Redaction that stopped inside a credential, or missed it, after the Dec 26 review: quoted
cookies, bearer tokens with a separator, CSV cells over two lines, connection strings."""

from __future__ import annotations

import csv
import io
import json
from http.cookies import SimpleCookie
from typing import Any

import pytest

from agentsec.gateway.holdback import Holdback
from agentsec.middleware.dlp import DEFAULT_DLP
from agentsec.middleware.redact import redact_text
from agentsec.middleware.validators import OutputGuard
from tests.timing import cpu_budget

# Fake secrets, joined at runtime.
S1, S2 = "Zq9v" + "Tmx4", "Lp7R" + "w2Kd"
S = S1 + S2
T = "Hj3n" + "Xc8b" + "Vf5g" + "Ys1m"
PW = "pass" + "word"
COOKIE = "[REDACTED:cookie_header]"
MARK = f"[REDACTED:{PW}_assignment]"


def _hidden(text: str) -> str:
    """The redacted text: no part of either secret is left in it, the default DLP policy cuts
    it too, and a second pass changes nothing."""
    out = redact_text(text)[0]
    for reader in (out, DEFAULT_DLP.scan(text, "output").text):
        assert not [p for p in (S1, S2, T) if p in reader], reader
    assert redact_text(out)[0] == out
    return out


def _slow(unit: str, head: str = "") -> None:
    for size in (50_000, 200_000):
        with cpu_budget(3.0, unit[:40]):
            redact_text((head + unit * (size // len(unit) + 1))[:size])


# --- Cookie values in quotes ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "out"),
    [
        (f'Set-Cookie: sid="{S}"; HttpOnly; Path=/', f"Set-Cookie: {COOKIE}"),
        (f'Cookie: theme=dark; sid="{S}"; csrf={T}', f"Cookie: {COOKIE}"),
        (f"Cookie: theme=dark; sid='{S}'; csrf={T}", f"Cookie: {COOKIE}"),
        (f'Cookie: a=""; sid="{S}\\"x"\nHost: x', f"Cookie: {COOKIE}\nHost: x"),
        (f"Cookie: lang=en; note=it's; sid={S}", f"Cookie: {COOKIE}"),
        (f"curl -H 'Cookie: sid=\"{S}\"' https://x", f"curl -H 'Cookie: {COOKIE}' https://x"),
        (f'<code>Cookie: sid="{S}"</code>', f"<code>Cookie: {COOKIE}"),
        (f"Cookie: {COOKIE}; sid={S}", f"Cookie: {COOKIE}; {COOKIE}"),
        # A quote that cannot close the header's string is part of the value.
        (f'Cookie: prefs={{"theme":"dark"}}; sid={S}; csrf={T}', f"Cookie: {COOKIE}"),
        (
            f"curl -H 'X: 1' -H 'Cookie: cart=[{{\"id\":1}}]; sid={S}' https://x",
            f"curl -H 'X: 1' -H 'Cookie: {COOKIE}' https://x",
        ),
        (f'Set-Cookie: sid="{S}', f"Set-Cookie: {COOKIE}"),
        (f'He said "hi": Set-Cookie: sid="{S}".', f'He said "hi": Set-Cookie: {COOKIE}'),
        (f"Cookie: a=b;\r\n sid={S}\r\nHost: x", f"Cookie: {COOKIE}\r\nHost: x"),
        (
            f'{{"log": "sent Cookie: a={{\\"b\\":1}}; sid={S}", "n": 1}}',
            f'{{"log": "sent Cookie: {COOKIE}", "n": 1}}',
        ),
    ],
)
def test_a_quoted_cookie_value_is_cut_whole(text: str, out: str) -> None:
    assert _hidden(text) == out


def test_a_quoted_cookie_in_json_and_from_the_standard_library() -> None:
    header = f'sid="{S}"; x={T}'
    for value in ({"Cookie": header, "Host": "x"}, {"m": json.dumps({"Cookie": header, "b": "c"})}):
        assert json.loads(_hidden(json.dumps(value))).keys() == value.keys()
    jar = SimpleCookie()
    jar["sid"] = f"{S1}/{S2}, =="
    assert '"' in jar.output()
    _hidden(jar.output())


@pytest.mark.parametrize(
    ("text", "out"),
    [
        ('{"Cookie": "a=", "b": "c"}', f'{{"Cookie": "{COOKIE}", "b": "c"}}'),
        ('{"Cookie":"a=","b":"","c":1}', f'{{"Cookie":"{COOKIE}","b":"","c":1}}'),
        ('curl -H "Cookie: a=b1"; next "x"', f'curl -H "Cookie: {COOKIE}"; next "x"'),
        ('x = "Cookie: a="; y = "z"', f'x = "Cookie: {COOKIE}"; y = "z"'),
        ('<a title="Cookie: a=">x</a> <b id="y">', f'<a title="Cookie: {COOKIE}">x</a> <b id="y">'),
        ("Cookie: oatmeal", "Cookie: oatmeal"),
        ("h:\n  Cookie: a=b\n  Host: x=1", f"h:\n  Cookie: {COOKIE}\n  Host: x=1"),
    ],
)
def test_a_quote_that_closes_the_string_still_ends_the_cookie(text: str, out: str) -> None:
    assert redact_text(text)[0] == out


@pytest.mark.parametrize(
    "unit",
    [
        'cookie:a="',
        'cookie:a="b\\"',
        'a="b"',
        "a'",
        "cookie:a='b'c",
        "[REDACTED:x];",
        "\\",
        ";\n a=",
    ],
)
def test_cookies_stay_linear(unit: str) -> None:
    _slow(unit, "Cookie: ")


# --- Authorization values with a separator inside -------------------------------------------------

AUTH = "[REDACTED:authorization_header]"


@pytest.mark.parametrize(
    ("text", "out"),
    [
        (f"Authorization: Bearer 7|{S}", f"Authorization: Bearer {AUTH}"),
        (f"Authorization: Custom {S}!{T}, next", f"Authorization: Custom {AUTH}, next"),
        *(
            (f"Authorization: Bearer {S}{c}{T}{c}", f"Authorization: Bearer {AUTH}{c}")
            for c in "|!$*@#,;()&^?%"
        ),
        (
            f'{{"Authorization": "Bearer 7|{S}", "Host": "x"}}',
            f'{{"Authorization": "Bearer {AUTH}", "Host": "x"}}',
        ),
        (
            f"map[Authorization:[Bearer 7|{S}] Accept:[*/*]]",
            f"map[Authorization:[Bearer {AUTH}] Accept:[*/*]]",
        ),
        (f"Bearer 7|{S}{T} x", "[REDACTED:bearer_token] x"),
    ],
)
def test_a_token_with_a_separator_is_cut_whole(text: str, out: str) -> None:
    assert _hidden(text) == out


@pytest.mark.parametrize(
    "after",
    ["&user=bob", ",host: x", ", x", ";", ").", "</code>", "&quot;,&quot;Host&quot;: x", "** x"],
)
def test_text_after_a_token_stays(after: str) -> None:
    out = f"Authorization: Bearer {AUTH}{after}"
    assert redact_text(f"Authorization: Bearer {S1}{after}")[0] == out


@pytest.mark.parametrize("value", ["$NAME", "${NAME}", "{name}", "<name>"])
def test_a_token_reference_stays(value: str) -> None:
    text = f"Authorization: Bearer {value}"
    assert redact_text(text)[0] == text


@pytest.mark.parametrize("unit", ["a|", "|", ",aaaaaaaa=", "authorization:bearer a|", "bearer 7|"])
def test_tokens_stay_linear(unit: str) -> None:
    _slow(unit, "Authorization: Bearer ")


# --- CSV and TSV rows with a line break in a quoted cell ------------------------------------------

EXPORTS = {
    "LastPass": f"url,username,{PW},totp,extra,name\nh1,bob,{S},,<note>,A\nh2,al,{T},,,B\n",
    "Bitwarden": f"name,notes,login_username,login_{PW},login_totp\nA,<note>,bob,{S},\nB,,al,{T},\n",
    "KeePass": f'"Title","Username","{PW}","Notes"\n"A","bob","{S}",<note>\n"B","al","{T}",""\n',
}


@pytest.mark.parametrize("name", EXPORTS)
@pytest.mark.parametrize("sep", [",", ";", "\t"])
@pytest.mark.parametrize("eol", ["\n", "\r\n"])
def test_a_line_break_in_a_cell_keeps_the_table(name: str, sep: str, eol: str) -> None:
    note = '"line one, ""x""\n\nline; two"'
    text = EXPORTS[name].replace(",", sep).replace("<note>", note).replace("\n", eol)
    if sep == "\t":  # as a spreadsheet writes it: only the note in quotes
        text = text.replace(f'"{S}"', S).replace(f'"{T}"', T).replace(f'"{PW}"', PW)
    out = _hidden(text)
    assert out == text.replace(S, MARK).replace(T, MARK)


def test_a_two_line_value_goes_whole() -> None:
    assert _hidden(f'user,{PW}\nbob,"{S}\n{T}"\nal,x\n') == f'user,{PW}\nbob,"{MARK}"\nal,{MARK}\n'


@pytest.mark.parametrize(
    "rows",
    [
        f'bob,{S},5" pipe\nal,{T},x\n',  # an inch mark opens no cell
        f'bob,{S},"open\nal,{T},x\n',  # nor does a quote nothing closes
        f'bob,{S},"open\nal,{T},"x"\n',
        f'bob,{S},"' + "y" * 9000 + f'\nal,{T},x"\n',  # or closes too late
    ],
)
def test_a_stray_quote_does_not_swallow_the_rows_below(rows: str) -> None:
    text = f"user,{PW},note\n{rows}"
    assert _hidden(text) == text.replace(S, MARK).replace(T, MARK)


@pytest.mark.parametrize(
    "rows",
    [
        f'bob,{S},"\nal,{T},"\ncy,{S},x\n',  # ditto marks
        f'bob,{S},"old laptop\nal,{T},screen 15"\n',
    ],
)
@pytest.mark.parametrize("sep", [",", ";", "\t"])
def test_rows_between_two_stray_quotes_are_still_read(rows: str, sep: str) -> None:
    text = f"user,{PW},note\n{rows}".replace(",", sep)
    assert _hidden(text) == text.replace(S, MARK).replace(T, MARK)


def _written(rows: list[list[str]], **dialect: Any) -> str:
    out = io.StringIO()
    csv.writer(out, lineterminator="\n", **dialect).writerows(rows)
    return out.getvalue()


@pytest.mark.parametrize("note", ['he said "hi"\nbye', "k" * 8200 + "\nend", "a\n\nb, c\nd"])
@pytest.mark.parametrize("sep", [",", ";", "\t", "|"])
@pytest.mark.parametrize("doubled", [True, False])
def test_a_multi_line_cell_in_any_dialect_keeps_the_table(
    note: str, sep: str, doubled: bool
) -> None:
    rows = [["user", "note", PW, "more"], ["bob", note, S, note], ["al", "x", T, "y"]]
    text = _written(rows, delimiter=sep, doublequote=doubled, escapechar=None if doubled else "\\")
    assert _hidden(text) == text.replace(S, MARK).replace(T, MARK)


@pytest.mark.parametrize(
    "row",
    [
        f'bob,x,"see\nuser,{PW}\nal,{S}\nend"\n',  # a table inside the quoted cell
        f'"see\nuser,{PW}\nal,{S}\nend"\n',  # and in a row that ends the table
    ],
)
def test_a_table_inside_a_quoted_cell_is_still_read(row: str) -> None:
    _hidden(f"user,{PW},note\n{row}")


def test_prose_still_ends_a_table() -> None:
    text = f'user,{PW},note\nThen "he\nsaid", and left, today\n'
    assert redact_text(text)[0] == text


def test_the_gateway_holds_a_multi_line_row() -> None:
    prose = "lorem ipsum dolor sit amet " * 6
    text = prose + "\n" + EXPORTS["LastPass"].replace("<note>", '"a\nb"') + prose * 6
    for size in (1, 7):
        stream = Holdback(OutputGuard.default(), 64)
        sent = "".join(stream.feed(text[i : i + size]) for i in range(0, len(text), size))
        assert S not in sent
        assert T not in sent


@pytest.mark.parametrize("unit", ['"\n', '"a\n', '",', 'x,"y\nz"\n', ',"\n"', 'x,"' + "y" * 60])
def test_csv_rows_stay_linear(unit: str) -> None:
    _slow(unit, f"x,{PW},y\n")
    _slow(f"x,{PW},y\n{unit}")  # a table that ends at once, again and again


# --- A key and its value in one CSV or sqlite3 row ------------------------------------------------


@pytest.mark.parametrize("sep", [",", ";", "|"])
def test_a_key_value_row_loses_its_value_only(sep: str) -> None:
    text = f"name,value\ndb_host,h1\ndb_{PW},{S}\napi_url,app01x\njwt_secret,{T}!\nregion,useast1\n"
    text = text.replace(",", sep)
    out = _hidden(text)
    assert out == text.replace(S, MARK).replace(f"{T}!", "[REDACTED:secret_assignment]")


def test_a_quoted_key_value_row() -> None:
    assert _hidden(f'"db_{PW}","{S},{T}"\n') == f'"db_{PW}","{MARK}"\n'


def test_a_value_that_reads_as_a_column_name_is_cut_and_the_rows_below_too() -> None:
    assert _hidden(f"{PW},hunter22\n{S},x\n") == f"{PW},{MARK}\n{MARK},x\n"
    _hidden(f"db_{PW},Summer24\ndb_host,h1\nsmtp_{PW},{S}\n")


@pytest.mark.parametrize(
    "text",
    [
        f"1|db_host|h1\n2|db_{PW}|{S}\n3|api_url|u\n",
        f"id,name,value\n1,db_host,h1\n2,db_{PW},{S}\n3,api_url,u\n",
        f"name,value,updated\ndb_{PW},{S},2026-01-01\napi_url,u,2026-01-02\n",
        f"'db_{PW}','{S}'\n'db_host','h1'\n",
        f"db_{PW}, {S}\n",
        f"Admin Password,{S}\n",
    ],
)
def test_a_pair_among_other_cells_loses_its_value_only(text: str) -> None:
    assert _hidden(text) == text.replace(S, MARK)


@pytest.mark.parametrize("sep", [",", "|"])
def test_a_header_that_reads_as_a_pair_still_opens_a_table(sep: str) -> None:
    out = _hidden(f"{PW},is2FAEnabled\n{S},yes\n{T},no\n".replace(",", sep))
    assert out.splitlines()[1:] == [f"{MARK}{sep}yes", f"{MARK}{sep}no"]


@pytest.mark.parametrize(
    "second",
    ["sha256", "SHA-256", "base64", "address1", "username"]
    + ["md5_hash", "s3_bucket", "sha1_hex", "is_2fa_enabled"],
)
def test_a_two_column_header_still_opens_a_table(second: str) -> None:
    assert _hidden(f"{PW},{second}\n{S},x\n") == f"{PW},{second}\n{MARK},x\n"


@pytest.mark.parametrize(
    "text",
    [
        "token,count\nthe,523\ntoken,152340\n",
        "api_key,description\n",
        "secret,field1\n",
        f"{PW},{PW}2\n",
        f"grep {PW}|base64\n",
        f"the {PW}, user1234\n",
        "db_host,dbhost01\n",
        *(
            f"{pair}\n"
            for pair in (
                "private_key,rsa4096",
                "api_key,v1beta1",
                "api_key,us-east-1",
                "token,gpt-4o-mini",
                "auth_token,Xoauth2",
                f"{PW},utf8mb4",
                f"{PW}|md5sum",
                "secret|sha256sum",
                "secret|passw0rd",
                "token;expires=3600",
                f"{PW},retries=3)",
                f"{PW};iterations=600000",
                f"{PW};required=true1",
                f"{PW},varchar255",
                f"id|integer\n{PW}|varchar(255)\ntoken|char(64)",
                f"{PW},min:8|max:72\ntoken,size:64",
                f"requests,2.32.0\n{PW},1.0.0-rc1",
                f"{PW},2026-12-01",
                "token|truncate(12)",
                "Reset the token, Python3.12",
                "login(token,User1Name)",
                "names (DB_PASSWORD_1, apiKey2), as read",
            )
        ),
    ],
)
def test_rows_that_hold_no_secret_stay(text: str) -> None:
    assert redact_text(text)[0] == text


@pytest.mark.parametrize(
    "unit", [f"{PW},a1b2c3D\n", f"{PW}|abc1\n", PW * 8 + ",", "a.b-c_,x\n", f"{PW},"]
)
def test_key_value_rows_stay_linear(unit: str) -> None:
    _slow(unit)


# --- XML: .NET settings, and an element's value on its own line -----------------------------------


@pytest.mark.parametrize("gap", ["", "\n    ", "\r\n\t"])
def test_a_dotnet_setting_loses_its_value(gap: str) -> None:
    text = f'<setting name="Db.Password" serializeAs="String">{gap}<value>{S}</value>'
    assert _hidden(text).endswith(f">{gap}<value>{MARK}</value>")
    _hidden(json.dumps({"config": text}))


@pytest.mark.parametrize("tag", ["<value>", '<value xml:space="preserve">', "<Value>\r\n  "])
@pytest.mark.parametrize("value", [S, f"{S1} {S2}", f"<![CDATA[{S1}]{S2}]]>"])
@pytest.mark.parametrize("after", ["", "\n  "])
def test_a_value_element_loses_its_text_in_any_layout(tag: str, value: str, after: str) -> None:
    element = f"{tag}{value}{after}</value>"
    for text in (
        f'<setting name="Password" serializeAs="String">\n{element}\n</setting>',
        f"<property>\n<name>x.{PW}</name>\n{element}\n</property>",
        f"<property>\n{element}\n<name>x.{PW}</name>\n</property>",
    ):
        assert f"{tag}{MARK}{after}</value>" in _hidden(text)
        _hidden(json.dumps({"config": text}))


@pytest.mark.parametrize("eol", ["\n", "\r\n", "\n\n"])
@pytest.mark.parametrize("value", [S, f"<![CDATA[{S}]]>"])
def test_an_element_value_on_its_own_line_is_cut(value: str, eol: str) -> None:
    for before, after in ((f"{eol}  ", eol), (f"{eol}  ", ""), ("", f"{eol}  ")):
        text = f"<db.{PW}>{before}{{}}{after}</db.{PW}>"
        assert _hidden(text.format(value)) == text.format(MARK)


@pytest.mark.parametrize(
    "text",
    [
        f"<{PW}>\n  ${{env.PW}}\n</{PW}>",
        f"<{PW}>\n  Must be long\n</{PW}>",
        f"<{PW}>\n  <min>12345678</min>\n</{PW}>",
        '<setting name="Host" serializeAs="String"><value>db01.internal</value></setting>',
    ],
)
def test_xml_without_a_secret_stays(text: str) -> None:
    assert redact_text(text)[0] == text


@pytest.mark.parametrize(
    "unit",
    ["<setting ", f'<setting name="{PW}" ', f"<{PW}>\n", f"<{PW}>\nabcd", f"<{PW}>\n<![CDATA["]
    + ["<value>", "<value>\n", "<value>a ", "<value>\\n", "<value><![CDATA[", "a ", "\n"],
)
def test_xml_stays_linear(unit: str) -> None:
    _slow(unit)
    _slow(unit, f"<name>{PW}</name><value>a")


# --- Connection strings and command arguments: a separator inside the password --------------------


@pytest.mark.parametrize(
    "text",
    [
        *(f"Server=h;Password={S1}{c}{S2};Database=x" for c in (",", " ", "&", ", ")),
        f"Password=ab,{S2};Server=h",  # the separator in the first 4 characters
        f"Server=h;Password={S1},{S2}",
        f"Server=h;Password={S1},{S2} is the string",
        f"Driver={{ODBC Driver 18 for SQL Server}};Server=x;UID=sa;PWD={{{S1};{S2}}}}}x}};",
        f'{{"cs": "Server=h;User Id=sa;Password={S1} {S2};"}}',
        f'{{"cs": "Server=h;User Id=sa;Password={S1} {S2}"}}',
        json.dumps({"m": json.dumps({"cs": f"Server=h;Password={S1},{S2}", "b": "c"})}),
        f"<add connectionString='Data Source=h;Password={S1}&amp;{S2};Initial Catalog=x'/>",
        f"kubectl create secret generic db --from-literal={PW}={S1},{S2} -n x",
        f"kubectl create secret generic db --from-literal='{PW}={S1} {S2}' -n x",
        f"terraform apply -var 'db_{PW}={S1} {S2}' -auto",
        f'docker run -e "API_TOKEN={S1};{S2}" img',
        json.dumps(["terraform", "-var", f"db_{PW}={S1} {S2}", "x"]),
        f"jdbc:sqlserver://h:1433;databaseName=x;user=sa;{PW}={S1},{S2};encrypt=true",
        f"jdbc:sqlserver://h:1433;databaseName=x;user=sa;{PW}={{{S1};{S2}}};encrypt=true",
        f"Provider=SQLOLEDB;Addr=h;Password={S1},{S2};",
        f"Server=h; Password = {S1},{S2}; Database=x",
        f'<add connectionString="Server=h;User Id=sa;Password={S1}&quot;{S2};Database=x" />',
        json.dumps({"Env": ["PATH=/bin", f"MYSQL_ROOT_PASSWORD={S1} {S2}", "X=1"]}, indent=1),
        json.dumps({"m": json.dumps({"Env": [f"MYSQL_ROOT_PASSWORD={S1} {S2}", "X=1"]})}),
        f'environment:\n  - "DB_PASSWORD={S1} {S2}"\n',
        f'Environment="DB_PASSWORD={S1} {S2}"',
    ],
)
def test_a_separator_in_a_password_does_not_end_it(text: str) -> None:
    _hidden(text)


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("Server=h;Password=", ";Database=app"),
        ("Server=h;Password=", " to db; retry"),
        ("set Password=", ", user=x"),
        ("set Password=", ", user=x; host=1"),
        ("Password=", " and then"),
        (f"DB_{PW.upper()}=", " ./run; HOST=1"),
        ("f(password=", ",timeout=3)"),
        ("?password=", "&next=/x"),
        ("?user=x&amp;password=", "&amp;host=b"),
        ("psql -d 'password=", " user=x host=h'"),
        ("curl -d 'password=", "&next=/x' https://x"),
        ('msg = "password=', ' was reset"'),
        ("Server=h;Password=", ","),
        ("&quot;cs&quot;: &quot;Server=h;Password=", "&quot;, &quot;b&quot;: 1"),
        ('sh -c "DB_PASSWORD=', ' ./run; FOO=1 make"'),
    ],
)
def test_text_after_a_password_stays(before: str, after: str) -> None:
    assert redact_text(before + S + after)[0] == before + MARK + after


@pytest.mark.parametrize(
    "text",
    [
        "Server=h;Password=${DB_PASSWORD};Database=x",
        "Server=h;Password=$(cat a b);Database=x",
        "Server={0};Password={1};Database={2}",
        "terraform apply -var 'db_password=$PW x'",
        "kubectl create secret generic db --from-literal=password=$PW",
        # Words where the password goes: the one-word rules find nothing either.
        'gh issue create --title "password=None crashes the login form"',
        'git commit -m "token=None is now refused, see the changelog"',
        'grep -rn "password=secret in config" docs/',
        'docker run --label "secret=false for this image" alpine',
        "curl -d 'password=YOUR_PASSWORD and more text' https://example.com",
        'helm install x --set "db_password=see the vault entry"',
        "Use Server=h;Password=the one from the vault, please;Database=x",
    ],
)
def test_a_reference_or_prose_where_a_password_goes_stays(text: str) -> None:
    assert redact_text(text)[0] == text


@pytest.mark.parametrize(
    "unit",
    [
        f"{PW}=a b",
        f"{PW}=a,b;",
        f"{PW}={{a;",
        f"server=h;{PW}=a b;x ",
        f"-v '{PW}=a ",
        f"--from-literal={PW}=a,",
        f"{PW} = a&quot;b;",
        "'DB_PASSWORD=a b ",
        '"A=',
    ],
)
def test_connection_strings_stay_linear(unit: str) -> None:
    _slow(unit, f"server=h;{PW}=")


# --- Quoted values that go on: a doubled quote, more lines, a heredoc -----------------------------


@pytest.mark.parametrize(
    ("text", "out"),
    [
        (f"{PW}: '{S1}''{S2}'\nx: 'y'\n", f"{PW}: '{MARK}'\nx: 'y'\n"),
        (f"f({PW}='{S1}''{S2}''', user='x')", f"f({PW}='{MARK}', user='x')"),
        (f'{PW}: "{S1}\n  {S2}"\nx: "y"\n', f'{PW}: "{MARK}"\nx: "y"\n'),
        (f"- {PW}: '{S1}\n\n  {S2}'\n", f"- {PW}: '{MARK}'\n"),
        (f'export DB_PASSWORD="{S}\r\n{T}"\r\nX=1\r\n', f'export DB_PASSWORD="{MARK}"\r\nX=1\r\n'),
        *(
            (
                f"{PW} = {op}\n\n  {S}\n{T}\n  EOT\nx = 1\n",
                f"{PW} = {MARK}\n\n  {MARK}\n  EOT\nx = 1\n",
            )
            for op in ("<<EOT", "<<-EOT", "<<~EOT", "<<'EOT'", "<<<EOT")
        ),
        (f"export DB_PASSWORD='{S1}'\\''{S2}'\n", f"export DB_PASSWORD='{MARK}'\n"),
        (f"export DB_PASSWORD='{S1}'\"'\"'{S2}'\n", f"export DB_PASSWORD='{MARK}'\n"),
        (f"t --{PW} '{S1}'\\''{S2}' run", f"t --{PW} '[REDACTED:cli_credential]' run"),
        (f'$Password = "{S1}""{S2}"\n', f'$Password = "{MARK}"\n'),
        (f'string {PW} = @"{S1}""{S2}";\n', f'string {PW} = @"{MARK}";\n'),
        (f'{PW}: "{S1}\n  {S2}" # prod\n', f'{PW}: "{MARK}" # prod\n'),
        (f'  "{PW}": "{S1}\n{S2}",\n', f'  "{PW}": "{MARK}",\n'),
        (f"DB_PASSWORD='{S}\n{T}' # x\n", f"DB_PASSWORD='{MARK}' # x\n"),
        # A heredoc with more after its word, in $(cat ...), or cut short.
        (f'my ${PW} = <<"EOT";\n{S}\nEOT\n', f'my ${PW} = <<"EOT";\n{MARK}\nEOT\n'),
        (f"{PW} = <<~EOT.chomp\n  {S}\nEOT\n", f"{PW} = {MARK}\n  {MARK}\nEOT\n"),
        (
            f"export DB_PASSWORD=\"$(cat <<'EOF'\n{S}\nEOF\n)\"\n",
            f"export DB_PASSWORD=\"$(cat <<'EOF'\n{MARK}\nEOF\n)\"\n",
        ),
        (f"{PW} = <<EOT\n{S}\n\n{T}\n", f"{PW} = {MARK}\n{MARK}\n"),
        (f"{PW} = <<EOT\n{S}\nEOT is not it\n{T}\nEOT\n", f"{PW} = {MARK}\n{MARK}\nEOT\n"),
    ],
)
def test_a_value_that_goes_on_is_cut_whole(text: str, out: str) -> None:
    assert _hidden(text) == out


@pytest.mark.parametrize(
    ("text", "out"),
    [
        ("x = ''\n", "x = ''\n"),
        (f"{PW} = '' if a else 'b'\n", f"{PW} = '' if a else 'b'\n"),
        (f"{PW} = '''{S}'''\n", f"{PW} = '''{MARK}'''\n"),
        (f'{PW} <<- "{S}"\n', f'{PW} <<- "{MARK}"\n'),
        (f'{PW} = "" if a else "b"\n', f'{PW} = "" if a else "b"\n'),
        (f'{PW} = """{S}"""\n', f'{PW} = """{MARK}"""\n'),
        (f'f({PW}="{S}", x="", y="z")', f'f({PW}="{MARK}", x="", y="z")'),
        # A quote nothing closes does not withhold what follows.
        (f"{PW}: '{S}'' and more\n", f"{PW}: '{MARK}'' and more\n"),
        (f'{PW}: "{S}\nuser: bob\nx: "y"\n', f'{PW}: "{MARK}\nuser: bob\nx: "y"\n'),
        (f'{PW}: "{S}\n' + "y\n" * 20 + '"\n', f'{PW}: "{MARK}\n' + "y\n" * 20 + '"\n'),
        (f'say {PW}: "{S}\nthe "end"\n', f'say {PW}: "{MARK}\nthe "end"\n'),
        (f"{PW} = <<EOT\n${{var.pw}}\nEOT\n", f"{PW} = {MARK}\n${{var.pw}}\nEOT\n"),
        ("cat <<EOF\nline\nEOF\n", "cat <<EOF\nline\nEOF\n"),
        (f"name = <<EOF\n{PW}\nEOF\n", f"name = <<EOF\n{PW}\nEOF\n"),
    ],
)
def test_text_after_a_quoted_value_stays(text: str, out: str) -> None:
    assert redact_text(text)[0] == out


@pytest.mark.parametrize(
    "unit",
    ["<<A\n", '""', "'\\''", "'\"'\"'", f'{PW}="a""', f"{PW}=<<A\n"]
    + ["''", f"{PW}='a''", f'{PW}="a\n', "a\n", f"{PW}=<<A\nb\n", "=<<A\nb\nA\n", "=<<A\n\n"],
)
@pytest.mark.parametrize("head", ["", f"{PW}: '", f'{PW}: "', f"{PW} = <<EOT\n"])
def test_long_values_stay_linear(unit: str, head: str) -> None:
    _slow(unit, head)
