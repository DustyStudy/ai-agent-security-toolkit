"""Redaction after round 2 of the Dec 27 review: log rows read as table headers, odd headers that
hid their table, the shell's <<<, highlighted HTML, label strings and cut here-strings."""

from __future__ import annotations

import html
import json
import re
from collections.abc import Callable

import pytest

from agentsec.middleware.audit import AuditLogger, MemorySink
from agentsec.middleware.dlp import DEFAULT_DLP
from agentsec.middleware.redact import redact_text
from agentsec.middleware.validators import OutputGuard
from tests.timing import cpu_budget

# Fake secrets, joined at runtime.
S1, S2 = "Zq9v" + "Tmx4", "Lp7R" + "w2Kd"
S = S1 + S2
T = "Hj3n" + "Xc8b" + "Vf5g" + "Ys1m"
PW = "pass" + "word"
MARK = f"[REDACTED:{PW}_assignment]"


def _hidden(text: str) -> str:
    """The redacted text: no part of either secret is left in it, DLP cuts them from an answer,
    and blocks a tool argument."""
    out = redact_text(text)[0]
    for reader in (out, DEFAULT_DLP.scan(text, "output").text):
        assert not [p for p in (S1, S2, T) if p in reader], reader
    assert DEFAULT_DLP.scan_args({"x": text}, "http").action == "block"
    return out


def _hidden_nothing(text: str) -> None:
    """No control changes the text or blocks a tool call for it."""
    assert redact_text(text)[0] == text
    assert DEFAULT_DLP.scan(text, "output").text == text
    assert DEFAULT_DLP.scan_args({"x": text}, "http").action is None


# --- Tables ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("sep", [",", ";", "\t", "|", '","'])
@pytest.mark.parametrize(
    "first",
    [
        "2026-12-01T10:00:00Z",
        "2026-12-01 10:00",
        "12/1/2026 9:05:01 AM",
        "[01/Dec/2026:10:00:00 +0000]",
        "al@example.org",
        "10.0.0.1:52344",
        "2001:db8::1",
        "::1",
        "/login?a=b",
        "https://example.org/login",
        "C:\\Users\\al",
    ],
)
def test_a_log_row_that_says_password_heads_no_table(sep: str, first: str) -> None:
    rows = [(first, "al", PW, "ok"), (first, "bo", "publickey", "ok"), (first, "cy", "totp", "no")]
    text = "\n".join(sep.join(row) for row in rows)
    text = '"' + text.replace("\n", '"\n"') + '"\n' if sep == '","' else text + "\n"
    head = sep.join(("time", "user", "method", "result"))
    for whole in (text, f"{head}\n{text}"):
        assert redact_text(whole)[0] == whole


@pytest.mark.parametrize(
    "text",
    [
        f"id;last, first;{PW}\n1;x;{S}\n2;Doe, Jo;{T}\n",
        f"id,a; b,{PW}\n1,x,{S}\n",
        f"id,usage | limit,{PW}\n1,x,{S}\n",
        f"id|last, first|{PW}\n1|x|{S}\n",
        f"user@host,@timestamp,{PW}\nal,1,{S}\n",
        f"id,site:url,ratio (1/2),{PW}\n1,x,2,{S}\n",
    ],
)
def test_a_header_cell_may_hold_another_separator(text: str) -> None:
    _hidden(text)


@pytest.mark.parametrize("cell", ["a (b", '5"', " x", "[x", "it's"])
def test_the_first_row_under_an_odd_header_may_look_odd(cell: str) -> None:
    out = _hidden(f",user,{PW},note\n0,al,{S},{cell}\n1,bo,{T},x\n")
    assert out == f",user,{PW},note\n0,al,{MARK},{cell}\n1,bo,{MARK},x\n"
    _hidden(f",user,{PW}\n0, al, {S}\n")


@pytest.mark.parametrize(
    "text",
    [
        f"Set the host, {PW}; then the port, user, and db.\nThen save; restart, and retry.\n",
        f"f(a:b,{PW},c)\ng(d:e,h,i)\n",
        f"{{a:1,{PW},c}}\n{{b:2,user,d}}\n",
    ],
)
def test_prose_and_code_head_no_table(text: str) -> None:
    assert redact_text(text)[0] == text


@pytest.mark.parametrize(
    "text",
    [
        f"tags: sso,{PW},mfa\nsummary: Use SSO, a code, or a key\n",
        f"tags: login,{PW},reset\ntitle: How to sign in, reset, and recover\n",
        f"Labels: auth,{PW}\nHi, I cannot sign in since the update.\n",
        f"ERROR missing fields: email,{PW},name\nretry in 5s, attempt 2, giving up soon\n",
        f"Header: email,name,{PW}\nEach row is one user, in any order, without quotes.\n",
        f"SELECT count(*),user,{PW}\nFROM t WHERE f(a, b, c)\n",
        f"$a=1,{PW},$b\nfoo $x, $y, $z\n",
        # A row of data below the real header, or at the start of a file that has none.
        f"id,subject,category,status\n1042,Can't sign in,{PW},open\n1043,No,hardware,open\n",
        f"1042,Can't sign in,{PW},open\n1043,No sound?,hardware,open\n",
        f"id,subject,category\nT-1,Help!,{PW}\nT-2,Slow wifi,network\nT-3,Off?,oauth2\n",
        f"rank,share,term,trend\n1,12%,{PW},up\n2,9%,monkey1,down\n",
        f"cost,item\n$12.50,{PW}\n$3.00,network\n",
        f"entity,field,action\nuser:12,{PW},changed\nuser:13,phone,changed\n",
    ],
)
def test_prose_or_data_under_a_line_that_says_password_stays(text: str) -> None:
    _hidden_nothing(text)


@pytest.mark.parametrize(
    "text",
    [
        f"created (UTC+00:00),user,{PW}\n2026,al,{S}\n2026,bo,correcthorse\n",
        f'"Date (GMT-1:00)","user","{PW}"\n"1","al","{S}"\n"2","bo","correcthorse"\n',
        f"id,https://schema.org/name,{PW}\n1,al,{S}\n",
        # Two exports in one file: the second header has a row right above it.
        f"n,user,note\n1,al,x\n,user,{PW}\n0,al,{S}\n",
    ],
)
def test_a_header_that_looks_like_data_still_heads_its_table(text: str) -> None:
    out = _hidden(text)
    assert "correcthorse" not in out


# --- The shell's here-string ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "value", [f"'{S}'", f'"{S}"', S, f"'bob {S}'", f"$'{S1}\\'{S2}'", f"{S1},{S2}"]
)
@pytest.mark.parametrize(
    "line",
    [
        "read -r DB_PASSWORD <<< {}",
        "read -r DB_PASSWORD <<<{}",
        f"IFS=: read -r user {PW} <<< {{}}",
        "read -r DB_PASSWORD _ <<< {}",
        f"read -r user {PW} host port <<< {{}}",
        "DB_PASSWORD=$(cat <<< {} )",
        'DB_PASSWORD="$(cat <<< {} )"',
    ],
)
def test_a_here_string_is_cut_and_the_next_lines_stay(line: str, value: str) -> None:
    out = _hidden(line.format(value) + "\necho one\necho two\n")
    assert out.endswith("\necho one\necho two\n")


@pytest.mark.parametrize(
    "text",
    [
        f'read -r user {PW} <<<"$creds"\necho one\necho two\n',
        f'read -r {PW} <<< "$(vault read x)"\necho one\n',
        f"read -r {PW} <<< $CREDS\necho one\n",
        "cat <<< hello\necho one\n",
    ],
)
def test_a_here_string_with_no_secret_stays(text: str) -> None:
    assert redact_text(text)[0] == text


def test_a_heredoc_read_into_more_names_is_cut() -> None:
    _hidden(f"read -r {PW} host <<EOF\n{S} db1\nEOF\n")


def test_phps_heredoc_is_still_cut() -> None:
    assert _hidden(f"${PW} = <<<EOT\n{S}\n{T}\nEOT;\n$x = 1;\n").endswith("$x = 1;\n")


@pytest.mark.parametrize(
    "word",
    [
        '"${creds[0]}"',
        '"${line#*=}"',
        '"${cred%%:*}"',
        '"${DB_PASS:-}"',
        '"${creds:?unset}"',
        '"${pair/:/ }"',
        '"${!name}"',
        "${x:0:8}",
        '"$user1:$pw"',
        '"$DB_USER ${DB_PASS}"',
        '"${CREDS:-$DEFAULT_CREDS}"',
        '"${1:-${DB_CREDS}}"',
        '"${a:-$(pass show x1)}"',
        '"$DB_USER-$DB_PASS"',
        '"$@"',
        '"$(echo "$CREDS" | tr ":" " ")"',
        "$(echo $CREDS | base64 -d)",
        '"$(printf \'%s:%s\\n\' "${CREDS%%:*}" "$2" | tr : \' \')"',
        '"$(base64 -d <<< "$CREDS")"',
        '"$(echo "$CREDS" 2>/dev/null)"',
        '"`echo -n $CREDS | base64 -d`"',
        "\"$(awk '{print($1)}' f1)\"",
        """"$(jq -r '.a | map(select(.b)) | .[0]' f1)\"""",
        '"$(kubectl get secret "$(basename "$x")" -o json)"',
        '"$(aws sts assume-role \\\n  --role-arn "$R1" \\\n  --output text)"',
        "`pass show db1`",
        '"`pass show db1`"',
    ],
)
def test_a_here_string_of_a_variable_stays(word: str) -> None:
    text = f"read -r user {PW} <<< {word}\necho one\n"
    _hidden_nothing(text)
    _hidden_nothing(json.dumps({"text": text}))


@pytest.mark.parametrize(
    "word",
    [
        f'"${{DB_PASS:-{S}}}"',
        f'"${{DB_PASS-{S}}}"',
        f'"${{DB_PASS:-$x{S1}-{S2}}}"',
        f'"${{DB_PASS:-$(echo {S})}}"',
        f'"$(echo -n {S})"',
        f"\"$(printf '%s' {S} | tr : ' ')\"",
        f'"$(echo $x {S})"',
        f"\"$(echo '${S}')\"",
        f'"$(true $(echo {S}))"',
        f'"$(true; echo {S})-$x"',
        f'"$user1-{S}"',
        f'"$user1:{S}"',
        f'"$user1 {S}"',
        f'"{S}:$user1"',
        f"'${S}'",
        f'"${{x}}{S}"',
    ],
)
def test_a_here_string_with_a_literal_is_cut(word: str) -> None:
    _hidden(f"read -r user {PW} <<< {word}\necho one\n")


# --- Highlighted HTML -----------------------------------------------------------------------------


def _tag(text: str, name: str = "span", attr: str = ' class="n"') -> str:
    return f"<{name}{attr}>{text}</{name}>"


Q = "&quot;"
HTML = {
    "pygments": f"{_tag(PW)} {_tag('=')} {_tag(Q + S + Q)}",
    "pygments json": f"{_tag(Q + PW + Q)}{_tag(':')} {_tag(Q + S + Q)}",
    "github yaml": f"{_tag(PW)}: {_tag(S)}",
    "highlight.js yaml": f"{_tag(PW + ':')} {_tag(S)}",
    "prism": f"{PW}{_tag('=')}{_tag(S)}",
    "bold": f"<b>{PW}</b>: <code>{S}</code>",
    "upper case": f"{_tag(PW, 'SPAN')} {_tag('=', 'SPAN')} {_tag(S, 'SPAN')}",
    "long attribute": f"{_tag(PW, 'u', ' title=' + 'a' * 300)} {_tag('=')} {S}",
    "split name": f"<mark>pass</mark>word{_tag('=')}{S}",
    "split value": f"{PW}={S1}<wbr>{S2}".replace("<wbr>", "<b>") + "</b>",
    "flag": f"{_tag('--' + PW)} {_tag(S)}",
    "react": f"{PW}: <!-- -->{S}",
    "react split": f"{_tag(PW)}<!-- -->=<!-- a <b> -- c -->{S}",
    "quoted >": f'{_tag(PW + ":")} <span class="flex [&>svg]:size-4 p-1">{S}</span>',
    "quoted > in name": f"<b title='a > b c'>{PW}</b>: {S}",
    "lone quote": f"<b title=don't>{PW}</b>: {_tag(S)} it's",
    "heredoc": f"client_secret {_tag('=')} &lt;&lt;EOT\n{S}\n{T}\nEOT\n",
}


@pytest.mark.parametrize("text", HTML.values(), ids=HTML)
def test_inline_tags_hide_no_secret(text: str) -> None:
    out = _hidden(f"<p>one</p> {text} <p>two</p>")
    assert out.startswith("<p>one</p> ") and out.endswith("<p>two</p>")


@pytest.mark.parametrize(
    "text",
    [
        f"{_tag(PW)} {_tag('=')} {_tag('getpass')}{_tag('()')}",
        f"{_tag('API key')} <a>Authentication-reference-guide1</a>",
        f"<li><b>{PW}</b> (<code>string</code>): required</li>",
        "<strong>Token</strong>: the value your client sends",
        "a <b and c> d",
    ],
)
def test_ordinary_pages_stay(text: str) -> None:
    assert redact_text(text)[0] == text


def _pygments(code: str) -> str:
    parts = re.findall(r"\s+|\"[^\"]*\"|'[^']*'|\w+|.", code)
    return "".join(x if x.isspace() else _tag(html.escape(x)) for x in parts)


@pytest.mark.parametrize(
    "code",
    [
        f'{PW} = os.environ["DB_PASSWORD"]',
        f"{PW} = os.getenv('DB_PASSWORD')",
        f'{PW} = os.environ.get("DB_PASSWORD")',
        "api_key = config['api_key']",
        f"{PW} = request.form['{PW}']",
        f'{PW}="$DB_PASSWORD"',
        f'{PW} = data.aws_ssm_parameter.db["x"].value',
        'token = jwt.encode(payload, key, algorithm="HS256")',
    ],
)
def test_highlighted_code_that_names_a_secret_stays(code: str) -> None:
    page = _pygments(code)
    for text in (page, html.escape(page), _go_json(page)):
        _hidden_nothing(text)


def _go_json(page: str) -> str:
    """As Go's encoding/json writes it."""
    text = json.dumps({"body": page})
    return text.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")


@pytest.mark.parametrize("wrap", [html.escape, _go_json, lambda x: html.escape(_go_json(x))])
@pytest.mark.parametrize("name", ["pygments", "github yaml", "split name"])
def test_escaped_tags_hide_no_secret(name: str, wrap: Callable[[str], str]) -> None:
    text = wrap(f"<p>one</p> {HTML[name]} <p>two</p>")
    out = _hidden(text)
    assert "one" in out and "two" in out
    log = AuditLogger(MemorySink(), chain_key=None, anchoring=None)
    logged = json.dumps(log.log("tool_result", output=text)["data"])
    assert S1 not in logged and S2 not in logged


def test_a_reference_at_the_end_of_a_value_goes_with_it() -> None:
    assert redact_text(f"<b>{PW}</b>={S}&#50;&#51; end")[0] == f"<b>{PW}</b>={MARK} end"


# --- A label string, then the secret as a string --------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        f"print('{PW}:', '{S}')",
        f'console.log("{PW}: ", "{S}");',
        f"print('{PW}:',\n      b'{S}')",
        f"x = '{PW}=' + \\\n    '{S}'",
        f"x = '{PW}=' + '{S}'",
        f'x = "{PW}=" + user +\n    get_salt() + "{S}"',
        f"print('API key:', '{S}')",
        f'fmt.Println("{PW}:", "{S1}-{S2}!")',
        f"echo '{PW}: ' . '{S}';",
        f"$u = '{PW}=' . $x->id . $y.'{S}';",
        f'cout << "{PW}: " << "{S}";',
        f'u = "{PW}=" & "{S}"',
        f"console.log(`{PW}:`, `{S}`)",
        f'log.info("{PW}: %s", "{S}")',
        f'print("{PW}: %s" % "{S}")',
        f'log.info("{PW}: {{}}", "{S}");',
        f'printf("{PW}: %s\\n", "{S1}`{S2}");',
        f'print("{PW}:\\n", "{S}")',
    ],
)
def test_a_string_after_a_label_string_is_cut(text: str) -> None:
    _hidden(text)


@pytest.mark.parametrize("depth", [1, 2])
@pytest.mark.parametrize(
    "text",
    [
        f'print("{PW}:", "{S}")',
        f'print(\n\t"{PW}:",\r\n    b"{S}",\n)',
        f'x = "{PW}=" + \\\n  user + "{S}"',
        f'x = "{PW}=" "{S}"',
        f'{PW}="$(cat <<< "{S}")"',
    ],
)
def test_code_in_a_json_string_is_read_the_same(text: str, depth: int) -> None:
    for _ in range(depth):
        text = json.dumps({"text": text})
    _hidden(text)
    assert S1 not in (OutputGuard.default().process(text).text or "")


@pytest.mark.parametrize(
    "text",
    [
        f'print("{PW}:", "********")',
        f'fields = ("{PW}:", "api_key2", "username2:")',
        f'f("{PW}:", "col-md-12")',
        f'getByLabel("{PW}:", "loginForm1")',
        f'open_page("{PW}:", "https://example.com/a1")',
        f'ask("{PW}:", "8 characters or more")',
        f'line.split("{PW}=", "utf-8")',
        f'log.info("{PW}: %s", "unset", "worker-12")',
        f"Set `{PW}:`, `api_key2` and `user2:`",
        f'print("{PW}:",\n    f"{{cfg.db1.name}}")',
        f'{{"a": "{PW}:", "b": "x", "digest2": "sha256"}}',
    ],
)
def test_a_plain_string_after_a_label_stays(text: str) -> None:
    assert redact_text(text)[0] == text


@pytest.mark.parametrize(
    "text",
    [
        f'row("{PW}:", "2026-12-01T10:00")',
        f'row("{PW}:", "{{{{user1.pw}}}}")',
        f'row("{PW}:", "<%=user1%>")',
        f'row("{PW}:", "${{user1.pw}}")',
        f'row("{PW}:", "{{0}}{{1}}abc")',
        f'page.fill("{PW}:", "input[name=pw1]")',
        f'page.fill("{PW}:", "//input[1]")',
        'post("/x?token=", "application/json;charset=utf-8")',
        f'require("{PW}:", "[A-Z0-9]{{8,}}")',
        f'page.fill("{PW}:", "#login-1>input")',
        f'printf("{PW}:", "%-10s|%5d")',
        f'field("{PW}:", "w-[120px]")',
        f'row("{PW}:", "R\u00e9initialiser1")',
    ],
)
def test_a_date_template_or_pattern_after_a_label_stays(text: str) -> None:
    _hidden_nothing(text)


@pytest.mark.parametrize(
    "text",
    [
        f'{{"customfield_10020":"Enter your {PW}:","customfield_10021":"Backup date"}}',
        f'{{\n  "field_10234": "{PW}:",\n  "field_10235" : "Email:"\n}}',
        '{"error":"Invalid token:","request_id_00123":"x"}',
        '{"example":"token=","x-order-10001":1}',
        f'{{"a":"{PW}:","6f0c8f3e-1111-4a2b-9c3d-aa11bb22cc34":"Email:"}}',
        f"['field_10234' => '{PW}:', 'field_10235' => 'Email:']",
    ],
)
def test_the_key_after_a_value_that_ends_in_a_label_stays(text: str) -> None:
    _hidden_nothing(text)
    assert OutputGuard.default().process(text).text == text


def test_a_string_before_a_colon_that_is_no_key_is_cut() -> None:
    _hidden(f'x = debug ? "{PW}=" + user + "{S}" : ""')
    _hidden(f'[{{"a": "{PW}:", "field_10235": "x"}}, "{PW}:", "{S}"]')


@pytest.mark.parametrize(
    "text",
    [
        f'const s={{email:"",{PW}:"",{PW}2:"",address1:""}};',
        f"var d={{user:'',{PW}:'',address1:'',address2:''}};",
        'var s={token:"",oauth2_url:"",x:1};',
        f'$user="";${PW}="";$db1name="app";',
        f'{PW}=""||cfg.db1.name||"x"',
        'Config{Password:"",Address1:""}',
        f'z.object({{user:z.string(),{PW}:"",address1:""}})',
        f"f({PW}:``,address1name:``)",
    ],
)
def test_the_field_after_an_empty_value_stays(text: str) -> None:
    _hidden_nothing(text)
    assert OutputGuard.default().process(text).text == text


@pytest.mark.parametrize(
    "tail",
    [
        "&useSSL=false&connectTimeout=3000",
        "&page=1&limit=50",
        ";Port=5432;",
        "&next=/home?tab=2",
        "&amp;page=1",
        ",ssl=True,abortConnect=False,connectTimeout=5000",
        "@db1.example.org:5432/app?x=1",
        "@10.0.0.1:5432/app",
        "/v1/items?x=1",
        "</td></tr><h3>",
    ],
)
def test_the_constant_end_of_a_built_url_stays(tail: str) -> None:
    assert redact_text(f'u = "{PW}=" + pw + "{tail}"')[0].endswith(f'"{tail}"')


@pytest.mark.parametrize(
    "value",
    [f"{{0}}{S}", f"${{x}}{S}", f"@{S}", f"/{S}?x=1", f",{S}", f"{S}[1]", f"${{x:-{S}}}"],
)
def test_a_secret_beside_a_template_or_sign_is_cut(value: str) -> None:
    _hidden(f'x = "{PW}=" + user + "{value}"')


# --- The audit log --------------------------------------------------------------------------------


def _logged(text: str) -> str:
    log = AuditLogger(MemorySink(), chain_key=None, anchoring=None)
    return json.dumps(log.log("tool_result", output=text)["data"])


LINES = [f"{S}{i:03d}" + "x" * 40 for i in range(200)]
RED = f"\x1b[31m{PW}\x1b[0m"


@pytest.mark.parametrize("key", [RED, "  " + RED, "export " + RED, "- " + RED, "$" + RED])
@pytest.mark.parametrize(
    "wrap", [lambda x: json.dumps({"out": x}), json.dumps, lambda x: repr([x])]
)
def test_a_coloured_name_that_opens_a_string(key: str, wrap: Callable[[str], str]) -> None:
    value = "\n".join(LINES[:6])
    assert S not in _logged(wrap(f'{key} = "{value}"\nthe end'))
    # An unclosed quote takes nothing after its line.
    text = json.dumps({"out": f'{key} = "{S}\nnote one\nnote two', "rc": 0})
    assert "note two" in _logged(text)


@pytest.mark.parametrize("quote", ["'", '"'])
@pytest.mark.parametrize("name", ["$client_secret", f"$env:{PW}", f"[string]${PW}"])
@pytest.mark.parametrize("end", ["\n", "\r\n"])
def test_a_cut_here_string_shows_no_line(quote: str, name: str, end: str) -> None:
    text = f"{name} = @{quote}{end}" + end.join(LINES) + f"{end}{quote}@{end}"
    for whole in (text, json.dumps({"out": text})):
        assert S not in _logged(whole)


@pytest.mark.parametrize(
    "line",
    [
        "read -r -d '' client_secret <<EOF",
        "IFS= read -r -d '' client_secret <<'EOF' || true",
        f"while read -r user {PW} host; do x; done; read {PW} host <<-EOF",
        "mapfile -t client_secret <<EOF",
    ],
)
def test_a_cut_heredoc_that_read_takes_shows_no_line(line: str) -> None:
    text = f"{line}\n" + "\n".join(LINES) + "\nEOF\n"
    for whole in (text, json.dumps({"out": text})):
        assert S not in _logged(whole)
    text = f"{line}\n{S}\nEOF\n" + "plain words here\n" * 700
    assert _logged(text).count("plain words") > 100


@pytest.mark.parametrize(
    "page",
    [
        f"{_tag('client_secret')} {_tag('=')} &lt;&lt;EOT\n{{}}\nEOT\n",
        f"{_tag('$client_secret')} {_tag('=')} {_tag('@&quot;')}\n{{}}\n&quot;@\n",
        "client_secret<!-- --> = &lt;&lt;EOT\n{}\nEOT\n",
    ],
)
@pytest.mark.parametrize("wrap", [str, html.escape, _go_json, lambda x: html.escape(_go_json(x))])
def test_a_cut_heredoc_in_a_page_shows_no_line(page: str, wrap: Callable[[str], str]) -> None:
    assert S not in _logged(wrap(page.format("\n".join(LINES))))


def test_the_text_after_a_closed_here_string_stays() -> None:
    text = f'${PW} = @"\n{S}\n{T}\n"@\n' + "plain words here\n" * 700
    logged = _logged(text)
    assert S not in logged and T not in logged and logged.count("plain words") > 100
    text = '$note = @"\n' + "plain words here\n" * 700
    assert _logged(text).count("plain words") > 100


# --- Cost -----------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "unit",
    [
        f"a@b,{PW},x:y,",
        f"x, y;{PW};z\n",
        f"read {PW} <<< ",
        f"read {PW} ",
        f"read {PW} <<< $a-",
        f"{PW}=$(cat <<< ",
        "<b x",
        "<!-- ",
        "<b \"'",
        "<b '" + '"' * 99,
        "<span><b>",
        f'"{PW}=" + a + b + ',
        f"`{PW}:%s` . $a->b.c << ",
        f"`{PW}:`,`" + "a" * 250,
        f'"{PW}="' + "\\\n" * 50,
    ],
)
def test_the_new_rules_are_linear(unit: str) -> None:
    with cpu_budget(3.0, unit[:40]):
        redact_text((unit * (200_000 // len(unit) + 1))[:200_000])
