"""Redaction that missed a credential after the Dec 27 review: tables with an odd header or a gap,
doubled quotes, values over several lines, $'...', cookies and XML in more layouts."""

from __future__ import annotations

import csv
import io
import json
import shlex

import pytest

from agentsec.gateway.holdback import Holdback
from agentsec.middleware.dlp import DEFAULT_DLP
from agentsec.middleware.redact import find_sensitive, redact_text, scan
from agentsec.middleware.validators import OutputGuard
from tests.timing import cpu_budget

# Fake secrets, joined at runtime.
S1, S2 = "Zq9v" + "Tmx4", "Lp7R" + "w2Kd"
S = S1 + S2
T = "Hj3n" + "Xc8b" + "Vf5g" + "Ys1m"
PW = "pass" + "word"
KEY = "api" + "_key"
COOKIE = "[REDACTED:cookie_header]"
MARK = f"[REDACTED:{PW}_assignment]"
PEM = "\n".join("MIIE" + c * 24 + S for c in "abc")


def _hidden(text: str) -> str:
    """The redacted text: no part of either secret is left in it, and the default DLP policy cuts
    it too."""
    out = redact_text(text)[0]
    for reader in (out, DEFAULT_DLP.scan(text, "output").text):
        assert not [p for p in (S1, S2, T) if p in reader], reader
    return out


def _streamed(text: str) -> str:
    """What the gateway releases of ``text`` before its final check."""
    text = "lorem ipsum dolor sit amet " * 8 + "\n" + text + "\nlorem ipsum dolor sit amet" * 20
    stream = Holdback(OutputGuard.default(), 64)
    return "".join(stream.feed(text[i : i + 5]) for i in range(0, len(text), 5))


def _slow(unit: str, head: str = "") -> None:
    for size in (50_000, 200_000):
        with cpu_budget(3.0, (head + unit)[:60]):
            redact_text((head + unit * (size // len(unit) + 1))[:size])


# --- Tables ---------------------------------------------------------------------------------------

HEADERS = {
    "pandas index": f",user,{PW}\n0,al,{S}\n1,bo,{T}\n",
    "two index columns": f",,{PW}\na,b,{S}\n",
    "crlf": f",user,{PW}\r\n0,al,{S}\r\n",
    "usage %": f"id,usage %,{PW}\n1,20,{S}\n",
    "colon": f"id,site:url,{PW}\n1,x,{S}\n",
    "many words": f"id,the time of the last login,{PW}\n1,x,{S}\n",
    "quoted comma": f'id,"last, first",{PW}\n1,"a, b",{S}\n',
    "semicolons": f'id;"last, first";{PW}\n1;"a, b";{S}\n',
    "quoted tab": f'"a\tb"\t{PW}\n"x"\t{S}\n',
    "quoted pipe": f'"a|b"|{PW}\n"x|y"|{S}\n',
    "line break": f'id,"a\nb",{PW}\n1,x,{S}\n',
    "two line breaks": f'"q\nr","a\nb",{PW}\n1,x,{S}\n',
    "comma in the password": f",user,{PW}\n0,al,{S},{T}\n",
    "secret key": f",user,{KEY}\n0,al,{S}\n",
}
GAPS = {
    "last cell empty": f" {PW} | note \n------+------\n {S} | \n {T} | x\n",
    "first cell empty": f" name | {PW} \n------+------\n      | {S}\n al   | {T}\n",
    "box drawing": f" name │ {PW} \n──────┼──────────\n      │ {S}\n",
    "sqlite nulls": f"id|{PW}|note\n|{S}|\n|{T}|x\n",
    "sqlite rows with outer pipes": f"id|{PW}\n|1|{S}|\n",
    "grid": f"+---+----+\n| a | {PW} |\n+===+====+\n| 1 | {S} |\n+---+----+\n| 2 | {T} |\n+---+----+\n",
    "blank line": f"id,user,{PW}\n0,al,{S}\n\n1,bo,{T}\n",
    "blank line after the header": f"id,user,{PW}\n\n0,al,{S}\n",
    "short row": f"id,user,{PW}\n0,al,{S}\nnote\n1,bo,{T}\n",
    "15 short rows": f"id,user,{PW}\n0,al,{S}\n" + "x\n" * 15 + f"1,bo,{T}\n",
    "short row with a quote": f'id,user,{PW}\n0,al,{S}\n"x\n1,bo,{T}\n',
    "short row that is a header": f"id,x,{PW}\n0,al,{S}\n{PW},x\n1,bo,{T}\n",
    "another table": f"id,user,{PW}\n0,al,{S}\n\n{KEY},user,x\n{T},bo,1\n",
    "tabs": f"id\tuser\t{PW}\n0\tal\t{S}\nx\n1\tbo\t{T}\n",
}


@pytest.mark.parametrize("text", [*HEADERS.values(), *GAPS.values()], ids=[*HEADERS, *GAPS])
def test_a_credential_column_is_read_under_any_header_and_past_a_gap(text: str) -> None:
    out = _hidden(text)
    assert redact_text(out)[0] == out
    assert out.count("\n") == text.count("\n")
    released = _streamed(text)
    assert S not in released and T not in released


@pytest.mark.parametrize(
    "text",
    [
        f"Set the host, {PW}, and port.\nThen save, restart, and retry.\n",
        f"connect(host, user, {PW})\nlogin(a, b, c)\n",
        f"cat x|grep {PW}|head\nls|sort1|wc\n",
        f"2026-12-01 10:00:00,123 INFO reset {PW}\n2026-12-01 10:00:01,456 ERROR lost\n",
        '{"url": {"url", "auth", "' + KEY + '"},\n    "outbound": {"on_secret", "on_pii", "x"},\n',
        "token,count\nthe,523\n",
        f"{PW},min:8|max:72\ntoken,size:64\n",
        "| key | value |\n+-----+-----+\n| host | db1 |\n+-----+-----+\n| port | 5432 |\n",
    ],
)
def test_lines_that_are_no_table_stay(text: str) -> None:
    assert redact_text(text)[0] == text


@pytest.mark.parametrize(
    "after", ["\nThen we go, wait, and restart\n", "\nname,role,team\nbob,admin,core\n", "Done.\n"]
)
def test_the_text_after_a_table_stays(after: str) -> None:
    assert (
        redact_text(f"id,user,{PW}\n0,al,{S}\n{after}")[0] == f"id,user,{PW}\n0,al,{MARK}\n{after}"
    )


@pytest.mark.parametrize("sep", [",", ";", "\t", "|"])
def test_an_empty_last_cell_does_not_take_the_next_rows(sep: str) -> None:
    buf = io.StringIO()
    rows = [["id", "user", PW, "note"]]
    rows += [[str(i), f"user{i}", f"{S}{i}", ""] for i in range(200)]
    csv.writer(buf, delimiter=sep, quoting=csv.QUOTE_ALL, lineterminator="\n").writerows(rows)
    out = _hidden(buf.getvalue())
    assert out.count("\n") == 201
    assert all(f'"user{i}"' in out for i in range(200))


# --- Doubled quotes -------------------------------------------------------------------------------


def _csv(*cells: str) -> str:
    buf = io.StringIO()
    csv.writer(buf, lineterminator="\n").writerow(cells)
    return buf.getvalue()


JSON_CELLS = [
    {PW: S},
    {"a": "", PW: S},
    {KEY: S, "b": 1},
    {"h": {"Authorization": "Bearer " + S}},
    {"h": {"Cookie": "sid=" + S}},
    [{"name": "DB_PASSWORD", "value": S}],
]
DOUBLED = [
    *("id,event\n" + _csv("1", json.dumps(x)) for x in JSON_CELLS),
    *("id,event\n" + _csv("1", json.dumps(x, indent=1)) for x in JSON_CELLS),
    *("id,event\n" + _csv("1", _csv("2", json.dumps(x))) for x in JSON_CELLS),
    *("1;" + _csv(json.dumps(x))[:-6] for x in JSON_CELLS[:3]),  # cut at the text's end
    f'var j = @"{{""{PW}"": ""{S}""}}";',
    f"INSERT INTO t VALUES (1, 'a', '{PW}=''{S}''')",
    f"INSERT INTO t VALUES (N'{{''{PW}'': ''{S}''}}')",
    f'x = "SET ""{PW}""=""{S1} {S2}"""',
    f"psql -c 'x' ; echo '{{''{PW}'': ''{S}''}}'",
]


@pytest.mark.parametrize("text", DOUBLED)
def test_a_string_with_doubled_quotes_is_read(text: str) -> None:
    _hidden(text)
    if '""' in text:
        assert DEFAULT_DLP.scan_args({"x": text}, "http").action == "block"
        assert S not in _streamed(text)


@pytest.mark.parametrize("text", [x for x in DOUBLED if '""' in x and "[\n" not in x])
def test_a_doubled_string_in_a_json_text_is_read_by_dlp_alone(text: str) -> None:
    for whole in (json.dumps({"csv": text}), json.dumps([text, "x"])):
        assert S not in DEFAULT_DLP.scan(whole, "output").text
    assert not DEFAULT_DLP.scan(json.dumps({"a": "", "b": {"c": "", PW: ""}}), "output").matches


def test_a_long_cell_is_not_streamed_before_its_secret() -> None:
    note = "a plain note of some words " * 40
    for cell in ({"note": note, PW: S}, {"note": note, "h": {"Authorization": "Bearer " + S}}):
        assert S not in _streamed(_csv("1", json.dumps(cell)))


@pytest.mark.parametrize(
    "text",
    [
        f'{PW}="" user="bob"',
        f"{PW}='' user='bob'",
        f'x = ""\n{PW} = ""\ny = "a value"\n',
        "'a''b'",
        '"a""b"',
        f'def f({PW}: str):\n    """Read ""{PW}"" from the prompt."""\n    return 1\n',
        f'"""\n{PW}: ""\nother:\n  x: ""\n"""\n',
        'say "" and "" then ""',
        f'a,b\n1,"{{""user"": ""bob"", ""{PW}"": null}}"\n',
    ],
)
def test_empty_and_adjacent_strings_stay(text: str) -> None:
    assert redact_text(text)[0] == text


# --- Cookies --------------------------------------------------------------------------------------

H = f'Cookie: theme="dark"; sid={S}; csrf={T}'
H1 = H.replace('"', "'")
COOKIES = [
    "h: '" + H1.replace("'", "''") + "'\nx: 1\n",
    'h: "' + H.replace('"', '""') + '"\nx: 1\n',
    "curl -H " + shlex.quote(H1) + " https://x\nx: 1\n",
    "curl -H '" + H1.replace("'", "'\\''") + "' https://x\nx: 1\n",
    'curl -H "' + H.replace('"', '"\'"\'"') + '" https://x\nx: 1\n',
    'curl -H "' + H.replace('"', '`"') + '" https://x\nx: 1\n',
    json.dumps("curl -H '" + H1.replace("'", "'\\''") + "' https://x") + "\nx: 1\n",
    json.dumps("curl -H " + shlex.quote(H1) + " https://x") + "\nx: 1\n",
    f"HTTP_COOKIE=sid={S}; csrf={T}\nx: 1\n",
    f"HTTP_COOKIE='sid={S}; csrf={T}'\nx: 1\n",
    f'export HTTP_COOKIE="sid={S}; csrf={T}"\nx: 1\n',
    f"    [HTTP_COOKIE] => sid={S}; csrf={T}\nx: 1\n",
    f"'HTTP_COOKIE' => 'sid={S}; csrf={T}',\nx: 1\n",
    f'["HTTP_COOKIE"]=>\n  string(33) "sid={S}; csrf={T}"\nx: 1\n',
    f"<tr><td>HTTP_COOKIE</td><td>sid={S}; csrf={T}</td></tr>\nx: 1\n",
    f"<td class='e'>HTTP_COOKIE </td><td class=\"v\">sid={S}</td>\nx: 1\n",
    f"<td>HTTP_COOKIE</td>\n<td class='code'><pre>'sid={S}; csrf={T}'</pre></td>\nx: 1\n",
    f"<td>HTTP_COOKIE</td><td><pre>&#x27;sid={S}; csrf={T}&#x27;</pre></td>\nx: 1\n",
    f"Set-Cookie: sid ={S}; Path=/\nx: 1\n",
    f"Set-Cookie: sid = {S}; Path=/\nx: 1\n",
    f"Cookie: sid ={S}; csrf ={T}\nx: 1\n",
    f"map[Cookie:[sid={S}; csrf={T}]]\nx: 1\n",
]


@pytest.mark.parametrize("text", COOKIES)
def test_a_cookie_is_cut_whole_in_any_quoting(text: str) -> None:
    out = _hidden(text)
    assert COOKIE in out and out.endswith("\nx: 1\n")
    assert S not in _streamed(text)


@pytest.mark.parametrize(
    ("text", "out"),
    [
        (
            f"curl -H 'Cookie: a={S}' 'https://x' -d 'b=c'",
            f"curl -H 'Cookie: {COOKIE}' 'https://x' -d 'b=c'",
        ),
        (f"curl -H 'Cookie: a={S}' '' 'x'", f"curl -H 'Cookie: {COOKIE}' '' 'x'"),
        (f'{{"Cookie": "a={S}", "b": ""}}', f'{{"Cookie": "{COOKIE}", "b": ""}}'),
        (f"f('Cookie: a={S}', '')", f"f('Cookie: {COOKIE}', '')"),
    ],
)
def test_the_text_after_a_cookie_string_stays(text: str, out: str) -> None:
    assert redact_text(text)[0] == out


@pytest.mark.parametrize(
    "text",
    [
        "Cookie: oatmeal",
        "cookie = parse(x=1)",
        'const cookie: string = "";',
        "HTTP_COOKIE == x",
        'if "HTTP_COOKIE" in environ: x = 1',
        "Cookie: the rule a = b",
    ],
)
def test_text_that_names_a_cookie_stays(text: str) -> None:
    assert redact_text(text)[0] == text


# --- Values over several lines --------------------------------------------------------------------

LINES = [
    f"DB_PASSWORD=$(cat << 'EOF'\n{S}\n{T}\nEOF\n)\nx: 1\n",
    f"DB_PASSWORD=$(cat <<\\EOF\n{S}\n{T}\nEOF\n)\nx: 1\n",
    f"DB_PASSWORD=$(cat<<EOF\n{S}\n{T}\nEOF\n)\nx: 1\n",
    f"DB_PASSWORD=$(cat - <<EOF\n{S}\n{T}\nEOF\n)\nx: 1\n",
    f"DB_PASSWORD=`cat <<EOF\n{S}\n{T}\nEOF`\nx: 1\n",
    f"read -r DB_PASSWORD <<EOF\n{S}\n{T}\nEOF\nx: 1\n",
    f"IFS= read -r -d '' {KEY.upper()} << 'EOF'\n{S}\n{T}\nEOF\nx: 1\n",
    f"mapfile -t DB_PASSWORD <<EOF\n{S}\n{T}\nEOF\nx: 1\n",
    f'${PW} = @"\n{S}\n{T}\n"@\nx: 1\n',
    f"$env:DB_PASSWORD = @'\n{S}\n{T}\n'@\nx: 1\n",
    f'DB_PASSWORD="\n{S}\n{T}\n"\nx: 1\n',
    f"DB_PASSWORD='\r\n{S}\r\n{T}'\r\nx: 1\n",
    f'  {PW}: "\n\n    {S}\n    {T}"\nx: 1\n',
    f'export {KEY.upper()}="\n{PEM}\n"\nx: 1\n',
    f'${PW} = "{S}\n{T}"\nx: 1\n',
]


@pytest.mark.parametrize("text", LINES)
def test_a_value_on_the_lines_after_its_key_is_cut_whole(text: str) -> None:
    assert _hidden(text).endswith("\nx: 1\n")


@pytest.mark.parametrize(
    "text",
    [
        "cat <<EOF\nhello there\nEOF\n",
        f'print("Enter the {PW}:")\nx = "\n"\n',
        f'{PW} = ""\nuser = "bob"\n',
        f'{PW}: "\n',
        f"read {PW}\necho done <<EOF\nhi\nEOF\n",
        f'label = f(\n    "{PW}: "\n    "is needed"\n)\n',
        f'{PW} = "\n$(vault read x)\n"\n',
    ],
)
def test_lines_after_a_name_with_no_value_stay(text: str) -> None:
    assert redact_text(text)[0] == text


LONG = " ".join(S1 + S2 for _ in range(30))


@pytest.mark.parametrize(
    "text",
    [
        f'DB_PASSWORD="\n{LONG}\n{LONG}\n"\n',
        f"DB_PASSWORD=$(cat << 'EOF'\n{LONG}\n{LONG}\nEOF\n)\n",
        f"read DB_PASSWORD <<EOF\n{LONG}\n{LONG}\nEOF\n",
        f'${PW} = @"\n{LONG}\n{LONG}\n"@\n',
        f"FOO=1 DB_PASSWORD=$'{LONG}' ./run\n",
        f'<prop key="{PW}">{LONG}</prop>',
        f'<property name="{PW}"><value>{LONG}</value></property>',
        f"<param-name>{PW}</param-name><param-value>{LONG}</param-value>",
        f"<key>{PW}</key><string>{LONG.replace(' ', '')}</string>",
        f"HTTP_COOKIE=a={LONG}\n",
    ],
)
def test_a_long_value_is_not_streamed_before_its_end(text: str) -> None:
    assert S not in _streamed(text)


# --- The shell's $'...' ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        f"FOO=1 DB_PASSWORD=$'{S}' ./run",
        f'FOO=1 DB_PASSWORD=$"{S1} {S2}" ./run',
        f"docker run -e DB_PASSWORD=$'{S1}\\'{S2}' run",
        f"tool --{PW}=$'{S1} {S2}' run",
        f"tool --{PW} $'{S1}\\n{S2}' run",
        f"mysql -u root -p$'{S}' run",
        f"sshpass -p $'{S}' ssh run",
        "cur" + f"l -u $'bob:{S1}\\'{S2}' https://x/run",
        f"curl -u bob:$'{S1} {S2}' https://x/run",
        f"curl -u bob:'{S1} {S2}' https://x/run",
        f'curl -u bob:"{S1} {S2}" https://x/run',
        f"curl -H $'Authorization: Bearer {S}' https://x/run",
        f"curl -H $'X-Api-Key: {S}' https://x/run",
        f"curl -H $'Cookie: a={S}' https://x/run",
        f"helm install --set $'db.{PW}={S}' run",
    ],
)
def test_a_dollar_quoted_value_is_cut_whole(text: str) -> None:
    assert _hidden(text).endswith("run")


@pytest.mark.parametrize(
    "text",
    [
        f"{PW}=$VAR ./run",
        f'{PW}="$PW" ./run',
        f"{PW}=$(cmd 'x') ./run",
        f"re.match(r'{PW}=$', line)",
        f"re.compile('{PW}=$').match('x')",
        f'var c = {PW}=$"{{x}}";',
        f'var c = {PW} = $"{{user.Name}}-{{salt}}";',
        f'FOO=1 {PW}=$"${{PW}}" ./run',
        f'FOO=1 {PW}=$"$PW" ./run',
        f'("{PW}=$", "x")',
        'cmds = ("curl -u admin:", "x", " y")',
    ],
)
def test_a_reference_after_a_dollar_stays(text: str) -> None:
    assert redact_text(text)[0] == text


# --- A separator inside a password ----------------------------------------------------------------

SPLIT = [
    ("host=h user=u {} dbname=x", ",;&"),
    ("{} host=h", ",;&"),
    ("jdbc:postgresql://h/db?user=u&{}&ssl=true", ",;"),
    ("https://x/login?{}", ",;"),
    ("https://x/login?a=b&amp;{}&amp;c=d", ",;"),
    ("POST {}&grant_type=client", ",;"),
    ("h:6379,{},ssl=True", ";&"),
    ("abortConnect=false,{},ssl=True", ";&"),
    ("docker run -e DB_{} img", ","),
    ("terraform apply -var db_{} -input=false", ","),
    ("tool --{} run", ","),
    ("java -Ddb.{} -jar x.jar", ","),
]


@pytest.mark.parametrize(("text", "sep"), [(t, c) for t, seps in SPLIT for c in seps])
def test_a_password_with_a_separator_inside_is_cut_whole(text: str, sep: str) -> None:
    out = _hidden(text.format(f"{PW}={S1}{sep}{S2}"))
    assert out == text.format(f"{PW}={MARK}")


@pytest.mark.parametrize(
    "flag", ["mysql -u root -p", f"tool --{PW} ", "tool --token ", "sshpass -p ", "mongosh -p "]
)
def test_a_comma_in_a_flags_value_is_cut_with_it(flag: str) -> None:
    out = _hidden(f"{flag}{S1},{S2} run")
    assert out.startswith(flag.strip()) and out.endswith("] run")


def test_a_long_password_with_separators_is_cut_whole() -> None:
    long = ",".join([S] * 40) + "," + S * 40
    assert redact_text(f"https://x/?{PW}={long}&a=b")[0] == f"https://x/?{PW}={MARK}&a=b"


def test_helm_takes_only_an_escaped_comma() -> None:
    out = _hidden(f"helm install --set a=b,db.{PW}={S1}\\,{S2},c=d x")
    assert out == f"helm install --set a=b,db.{PW}={MARK},c=d x"
    assert redact_text(f"helm install --set db.{PW}={S},c=d x")[0].endswith(",c=d x")


@pytest.mark.parametrize(
    ("text", "out"),
    [
        (f"docker run -e {PW}={S};echo done", f"docker run -e {PW}={MARK};echo done"),
        (f"docker run -e {PW}={S}&& echo done", f"docker run -e {PW}={MARK}&& echo done"),
        (f"mount -o user=x,{PW}={S},uid=1 //h/x", f"mount -o user=x,{PW}={MARK},uid=1 //h/x"),
        (f"https://x/?{PW}={S}, then go", f"https://x/?{PW}={MARK}, then go"),
        (f"https://x/?{PW}={S};next=1", f"https://x/?{PW}={MARK};next=1"),
        (f"h:6379,{PW}={S},ssl=True;x", f"h:6379,{PW}={MARK},ssl=True;x"),
        (f"host=h {PW}={S}; run", f"host=h {PW}={MARK}; run"),
    ],
)
def test_text_after_the_separator_stays(text: str, out: str) -> None:
    assert redact_text(text)[0] == out


# --- XML ------------------------------------------------------------------------------------------

NOTE = "<!-- the prod - one -->"
XML = [
    f'<setting name="Password" serializeAs="String">\n{NOTE}\n<value>{S}</value></setting>',
    f'<setting name="Password"><value>{NOTE}{S}</value></setting>',
    f"<property><name>x.{PW}</name>{NOTE}<value>{S}</value></property>",
    f"<property><value>{S}</value>{NOTE}<name>x.{PW}</name></property>",
    f"<{PW}>{NOTE}\n{S}</{PW}>",
    f'<property name="{PW}"><value>{S}</value></property>',
    f'<property name="{PW}">\n  <value><![CDATA[{S}]]></value></property>',
    f'<property name="hibernate.connection.{PW}">{S}</property>',
    f'<property type="x" name="connection.{PW}">\n  {S}\n</property>',
    f'<prop key="db.{PW}">{S}</prop>',
    f"<prop key='{KEY}'>{S}</prop>",
    f'<entry key="db.{PW}">{S}</entry>',
    f'<data name="DbPassword" xml:space="preserve"><value>{S}</value></data>',
    f"<init-param><param-name>db.{PW}</param-name><param-value>{S}</param-value></init-param>",
    f"<init-param><param-value>{S}</param-value><param-name>db.{PW}</param-name></init-param>",
    f"<dict><key>{PW}</key>\n  <string>{S}</string></dict>",
]


@pytest.mark.parametrize("text", XML)
@pytest.mark.parametrize("wrap", [str, json.dumps])
def test_a_named_element_loses_its_text(text: str, wrap: type[str]) -> None:
    out = _hidden(wrap(text))
    assert out.count("<") >= text.count("<") - 2 * ("CDATA" in text or f"</{PW}>" in text) - 1
    assert S not in _streamed(wrap(text))


@pytest.mark.parametrize(
    "text",
    [
        '<data name="Password" xml:space="preserve"><value>Kennwort</value></data>',
        '<data name="Password"><value>Enter 1 to 8 letters</value></data>',
        f'<entry key="{PW}.label">Your {PW}</entry>',
        f"<key>{PW}</key><string>Passwort</string>",
        f'<property name="{PW}"/><property name="x">y</property>',
        f'<property name="{PW}"><value>${{db.pw}}</value></property>',
        f'<prop key="{PW}">${{DB_PW}}</prop>',
        f'<property name="{PW}.policy">strict</property>',
        f"<param-name>{PW}</param-name><!-- set it --><param-value></param-value>",
    ],
)
def test_labels_and_references_in_xml_stay(text: str) -> None:
    assert redact_text(text)[0] == text


@pytest.mark.parametrize("before", ["", "\u00e9", "\u00e9 ", "\uff50 "])
def test_the_shared_starts_change_no_finding(before: str, monkeypatch: pytest.MonkeyPatch) -> None:
    flags = [f"tool --{PW} {S}", f"mysql -p{S}", f"tool --token {S1},{S2}"]
    texts = [before + x for x in (*LINES, *COOKIES, *DOUBLED, *HEADERS.values(), *flags)]
    texts += [before + t.format(f"{PW}={S1}{c}{S2}") for t, seps in SPLIT for c in seps]
    found = [find_sensitive(x, raw=True) for x in texts]
    monkeypatch.setattr(scan, "_PREFILTER_ON", False)
    assert [find_sensitive(x, raw=True) for x in texts] == found


# --- Cost -----------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("head", "unit"),
    [
        ("", f",x,{PW}\n"),
        (f",x,{PW}\n", "a\n"),
        (f",x,{PW}\n", '"a\n'),
        (f",x,{PW}\n", "1,2,3\na\n"),
        ("", f'"a\n",{PW}\n'),
        (f'{PW},"a\n', '",'),
        ("", f"{PW},x\na\n"),
        ("+--+--+\n", f"| a | {PW} |\n+==+==+\n"),
        ("", '""'),
        ("", '"'),
        ("", "'"),
        ("a,", '"""'),
        ("", ' "a""'),
        ("", " 'a''b' "),
        ('x,"{', '""a"":""b"",'),
        ("Cookie: a='", "''"),
        ("'Cookie: a=", "'\\''"),
        ('"Cookie: a=', '""'),
        ("'Cookie: a=", "'\"'\"'"),
        ('"Cookie: a=', '`"'),
        ("", "HTTP_COOKIE=\n"),
        ("Set-Cookie: ", "a "),
        (f'{PW}="\n', "a\n"),
        ("", f'{PW}="\n'),
        ("", f"{PW}=@'\n"),
        ("", "read a <<E\n"),
        ("read ", f"{PW} "),
        (f"{PW}=$'", "a\\'"),
        ("", f"{PW}=$'"),
        ("curl -u $'a:", "\\'"),
        ("?", f"{PW}=a,b"),
        (f"?{PW}=a", ",b"),
        (f"?{PW}=a", ",b="),
        ("host=h ", f"{PW}=a,b "),
        ("h:1,", f"{PW}=a;b,"),
        ("-", f"-{PW}=a,b "),
        (f"--{PW} a", ",b"),
        ("", f"--{PW} a,b "),
        ("mysql ", "-pa,b "),
        ("", '\\"\\"'),
        ('"x,', '\\"{\\"\\"a\\"\\":'),
        (f'{PW}=$"', 'a\\"'),
        ("", f'{PW}=$"'),
        ("--set ", f"{PW}=a\\,"),
        ("", f"{PW}=a;!"),
        ("", f"{PW}=a,!"),
        ("", f"{PW}={PW}="),
        ("", f"{PW}=" * 9 + "a,!"),
        ("", f"-{PW}=a,!"),
        ("", "--set a"),
        ("", "<!--"),
        ("<value>a</value>", "<!-- -->"),
        ("", f"<key>{PW}</key><!--"),
        ("", f'<prop key="{PW}">'),
        ("", '<prop key="a" '),
        ("", "<param-value>a"),
    ],
)
def test_the_new_rules_stay_linear(head: str, unit: str) -> None:
    _slow(unit, head)
