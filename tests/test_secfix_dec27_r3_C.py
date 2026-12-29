"""Redaction after round 3 of the Dec 27 review: empty strings in code, files in JSON strings,
PowerShell here-strings, escaped heredocs and the shell's <<< with a command."""

from __future__ import annotations

import html
import json

import pytest

from agentsec.gateway.holdback import Holdback
from agentsec.middleware.audit import AuditLogger, MemorySink
from agentsec.middleware.dlp import DEFAULT_DLP
from agentsec.middleware.redact import redact_text
from agentsec.middleware.validators import OutputGuard
from tests.timing import cpu_budget

# Fake secrets, joined at runtime.
S = "Zq9v" + "Tmx4" + "Lp7R" + "w2Kd"
T = "Hj3n" + "Xc8b" + "Vf5g" + "Ys1m"
PW = "pass" + "word"
SECRET = "client_" + "secret"
GUARD = OutputGuard.default()


def _hidden(text: str, *, args: bool = True) -> None:
    """No reader shows a secret of ``text``, and a tool call that carries it is blocked."""
    guard = GUARD.process(text)
    shown = redact_text(text)[0], DEFAULT_DLP.scan(text, "output").text, guard.text
    for reader in shown if guard.allowed else shown[:2]:
        assert S not in reader, reader
        assert T not in reader, reader
    if args:
        assert DEFAULT_DLP.scan_args({"x": text}, "http").action == "block"


def _delivered(text: str) -> None:
    """The guard delivers ``text`` without its secrets, and does not change it again."""
    _hidden(text)
    guard = GUARD.process(text)
    assert guard.allowed, text
    assert GUARD.process(guard.text).text == guard.text


def _kept(text: str) -> None:
    assert redact_text(text)[0] == text
    assert DEFAULT_DLP.scan(text, "output").text == text
    guard = GUARD.process(text)
    assert guard.allowed
    assert guard.text == text
    assert DEFAULT_DLP.scan_args({"x": text}, "http").action is None


# --- An empty string in code ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        f'useState({{ email: "", {PW}: "", remember: false }});\nreturn <Login title="Sign in" />;\n',
        f'def login(user="", {PW}="", host="db1"):\n    return connect(user, host)\n',
        f'{PW} = ""\nhost = "db1"\nprint("ready")\n',
        'setToken(""); state.token = ""; localStorage.removeItem("session"); go("/login");\n',
        f'x={{{PW}:"",name:"al",address:"12 High St"}};go()',
    ],
)
def test_an_empty_credential_in_code_is_kept(code: str) -> None:
    for text in (code, json.dumps({"o": code}), json.dumps({"o": json.dumps({"i": code})})):
        _kept(text)


@pytest.mark.parametrize("lead", ["", " ", ",", ";", ")", "}"])
def test_a_doubled_quote_still_opens_a_value(lead: str) -> None:
    for text in (
        f'id,data\n1,"{{""user"": """", ""{PW}"": ""{lead}{S}""}}"\n',
        f'var s = @"{{""{PW}"":""{lead}{S}""}}";\n',
        f"INSERT INTO t VALUES ('{{''{PW}'': ''{lead}{S}''}}');\n",
    ):
        _hidden(text)
        _hidden(json.dumps({"o": text}))


def test_a_value_after_an_empty_one_is_hidden() -> None:
    _hidden(json.dumps({"o": f'x={{{PW}:"",{PW}2:"{S}"}}'}))
    _hidden(json.dumps({"o": f'{PW} = ""; api_key = "{S}"; go()'}))


# --- A file or a command's output in a JSON string ------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        f"id,user,{PW}\n0,al,{S}\n1,bo,{T}\n",
        f'"id","user","{PW}"\n"0","al","{S}"\n"1","bo","{T}"\n',
        f"id\tuser\t{PW}\n0\tal\t{S}\n1\tbo\t{T}\n",
        f"| user | {PW} |\n|---|---|\n| al | {S} |\n| bo | {T} |\n",
        f" id | {PW} \n----+------\n 0 | {S}\n 1 | {T}\n(2 rows)\n",
        f"{PW}: |\n  {S}\n  {T}\nuser: al\n",
        f"{SECRET} = <<EOT\n{S}\n{T}\nEOT\n",
        f"host: db1\n{PW}: {S}\napi_key: {T}\n",
        f"machine db.example.com\nlogin al\n{PW} {S}\n",
        f"host=db1\ttoken={S}\tport=5",
    ],
)
def test_a_text_in_a_json_string_reads_as_the_text(text: str) -> None:
    _hidden(json.dumps({"stdout": text}))
    _hidden(json.dumps({"o": json.dumps({"stdout": text, "code": 0})}))
    _hidden(repr({"stdout": text}))


def test_a_string_with_lines_keeps_what_is_beside_a_secret() -> None:
    text = json.dumps({"stdout": f"id,user,{PW}\n0,al,{S}\n", "next": "row,one,two\n1,bo,three\n"})
    assert redact_text(text)[0] == text.replace(S, f"[REDACTED:{PW}_assignment]")
    _kept(json.dumps({"stdout": f"Your {PW} was changed.\nSign in again.\n", "a": "x\ty"}))
    _kept(json.dumps({"path": "C:\\new\\tokens\\readme.txt", "log": "a\tb\n"}))


def test_a_string_cut_before_its_end_is_read() -> None:
    text = json.dumps({"o": f"id,{PW}\n1,{S}\nmore\n"})
    end = text.index("more")
    for cut in (end, end - 1, end + 2):  # after an escape, inside it, after it
        _hidden(text[:cut])


def test_many_strings_with_lines_are_read_in_linear_time() -> None:
    unit = f'{{"m": "{PW}\\n"}}, '
    with cpu_budget(3):
        redact_text(unit * (150_000 // len(unit)))
        redact_text(f'"\\n{PW}' * 13_000)


# --- PowerShell's here-string ---------------------------------------------------------------------


def _logged(text: str) -> str:
    log = AuditLogger(MemorySink(), chain_key=None, anchoring=None)
    return json.dumps(log.log("tool_result", output=text)["data"])


@pytest.mark.parametrize(
    "op",
    [
        "= ConvertTo-SecureString @Q\n{}\nQ@ -AsPlainText -Force",
        "= ConvertTo-SecureString -String @Q\n{}\nQ@ -AsPlainText",
        "= convertto-securestring -AsPlainText -Force @Q\n{}\nQ@",
        "= ConvertTo-SecureString -String:@Q\n{}\nQ@ -Force",
        "= (@Q\n{}\nQ@)",
        "= (ConvertTo-SecureString @Q\n{}\nQ@ -AsPlainText -Force)",
        "+= @Q\n{}\nQ@",
    ],
)
def test_a_here_string_behind_its_cmdlet_is_hidden(op: str) -> None:
    for quote in "\"'":
        text = f"${PW} {op.replace('Q', quote)}\n"
        _hidden(text.format(f"{S}\n{T}"))
        _hidden(json.dumps({"o": text.format(f"{S}\n{T}")}))
    # Cut before its end, too.
    assert S not in _logged(text.format(f"{S} a line of it\n" * 200))


def test_a_here_string_under_another_name_is_kept() -> None:
    _kept('$note = @"\nplain words here\nand more\n"@\n')
    _kept("$body += @'\nplain words here\n'@\n")


# --- A heredoc with only its opener escaped -------------------------------------------------------


@pytest.mark.parametrize(
    "head",
    [
        f"{SECRET} = &lt;&lt;EOT",
        f"{SECRET} = &#60;&#x3c;EOT",
        f"<pre>{SECRET} = &lt;&lt;EOT",
        f"read -r {SECRET} &lt;&lt;EOT",
        f"{SECRET} = %3C%3CEOT",
        f"{SECRET} = &amp;lt;&amp;lt;EOT",
        f"${SECRET} = @&quot;",
    ],
)
def test_a_heredoc_with_only_its_opener_escaped_is_hidden(head: str) -> None:
    # 200 lines, more than the 1,024 characters around an escape.
    body = f"{S} a plain line of it\n" * 200
    text = f"{head}\n{body}" + ("&quot;@\n" if "@" in head else "EOT\n")
    assert S not in redact_text(text)[0]
    assert S not in _logged(text)
    assert S not in DEFAULT_DLP.scan(text, "output").text


def test_an_escaped_heredoc_with_no_label_is_kept() -> None:
    _kept(html.escape("cat <<EOT\nplain words here\nand more\nEOT\n") * 3)


# --- The shell's <<< with a command ---------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        f"read -r {PW} <<< $(echo {S})",
        f"read -r {PW} <<< $(echo '{S}')",
        f'read -r {PW} <<< "$(echo "{S}")"',
        f'read -r {PW} <<< "$(cat <<< {S})"',
        f"read -r {PW} <<< $(cat <<< '{S}')",
        f'read -r {PW} <<< "$(base64 -d <<< "{S}")"',
        f"read -r {PW} <<< $(echo {S} | (tr a b))",
        f"{PW}=$(base64 -d <<< {S})",
        f'{PW}="$(base64 -d <<< {S})"',
        f"{PW}=`base64 -d <<< '{S}'`",
    ],
)
def test_a_literal_in_a_command_behind_a_here_string_is_hidden(command: str) -> None:
    _hidden(command + "\n")
    _hidden(json.dumps({"o": f"cd /srv\n{command}\n"}))


@pytest.mark.parametrize(
    "command",
    [
        f"read -r {PW} <<< $(cat /run/x)",
        f'read -r {PW} <<< $(echo "$CREDS" | cut -d: -f2)',
        f'read -r user {PW} <<< "$(echo "$CREDS" | tr : " ")"',
        f'read -r {PW} <<< "$(base64 -d <<< "$ENC")"',
    ],
)
def test_a_here_string_of_a_command_s_output_is_kept(command: str) -> None:
    _kept(command + "\n")
    _kept(json.dumps({"o": f"cd /srv\n{command}\n"}))


# --- Found in those fixes -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "snippet",
    [
        json.dumps({PW: S}),
        f'<add key="{PW}" value="{S}"/>',
        f"{{'{PW}': '{S}'}}",
    ],
)
def test_a_double_escape_far_inside_a_string_is_decoded_twice(snippet: str) -> None:
    lines = "an ordinary line of the feed\n" * 50
    shown = html.escape("<pre>" + html.escape(snippet) + "</pre>")
    _hidden(json.dumps({"body": f"your token\n{lines}{shown}\n{lines}"}))


@pytest.mark.parametrize(
    "text",
    [
        f"id,user,{PW}\n0,al,{S}\n1,bo,{T}\n",
        f"| user | {PW} |\n|---|---|\n| al | {S} |\n| bo | {T} |\n",
        f"{PW}: |\n  {S}\n  {T}\nuser: al\n",
        f"it's one\n{PW}: {S}\napi_key: {T}\n",
    ],
)
def test_a_text_in_python_bytes_reads_as_the_text(text: str) -> None:
    done = f"CompletedProcess(args=['x'], returncode=0, stdout={text.encode()!r}, stderr=b'')"
    _hidden(done)
    _hidden(repr((text.encode(), b"")))
    _hidden(json.dumps({"r": done}))


@pytest.mark.parametrize(
    "code",
    [
        f'<Login user="" {PW}=""/>\n<Title text="Sign in"/>\n',
        f'<Login {PW}="">\n<Title text="Sign in"/>\n',
        f"return ['{PW}' => \"\", 'host' => \"db1\"];\n",
        f'{PW} = ""\t; set later\nhost = "db1"\n',
        f'{PW} = ""# set in CI\nhost = "db1"\n',
        f'{PW} <- ""\nhost <- "db1"\n',
        f'{PW} = "".join(parts)\nhost = "db1"\n',
        f'{PW}=""&host="db1"\n',
    ],
)
def test_more_empty_credentials_in_code_are_kept(code: str) -> None:
    _kept(code)
    _kept(json.dumps({"o": code}))


@pytest.mark.parametrize("op", [": ", ":", " => ", "="])
def test_a_doubled_value_that_starts_with_a_mark_is_hidden(op: str) -> None:
    for lead in "/#.&>":
        _hidden(f'id,data\n1,"{{""user"": ""al"", ""{PW}""{op}""{lead}{S}""}}"\n')


@pytest.mark.parametrize(
    "field",
    [
        f'<input type="{PW}" name="{PW}" required>',
        f'<input type="{PW}" class="wide" id="pw" placeholder="Your {PW}">',
        f'<input name="{PW}" type="{PW}" value="">',
        f'<input type="{PW}" name="{PW}" value={{{PW}}} />',
    ],
)
def test_a_password_field_is_kept(field: str) -> None:
    _kept(f"<p>Sign in</p>\n{field}\n")
    _kept(json.dumps({"o": f"<p>Sign in</p>\n{field}\n"}))


@pytest.mark.parametrize(
    "text",
    [
        f'<input type="{PW}" value="{S}">',
        f'<input type="{PW}" name="q" class="wide" value="{S}">',
        f'<input type="{PW}" name="{PW}" value="{S}">',
        f'<param name="{PW}" value="{S}"/>',
        f'<input name="{PW}" value={{{S}}} />',
        f'var {PW} string = "{S}"',
    ],
)
def test_a_value_in_a_password_field_is_hidden(text: str) -> None:
    _hidden(text)


@pytest.mark.parametrize("end", ["\n", " \n", "\n\n", "\r\n", "\t"])
def test_a_prompt_that_ends_a_string_is_kept(end: str) -> None:
    prompt = f"{PW.title()}:{end}"
    _kept(json.dumps({"stderr": prompt, "code": 0}))
    _kept(json.dumps([{"t": prompt}, {"t": "Signed in as al\n"}]))
    _kept(json.dumps({"r": json.dumps({"stderr": prompt, "code": 0})}))
    _hidden(json.dumps({"r": json.dumps({"stderr": f"{prompt}{S}\n", "code": 0})}))


def test_a_block_far_inside_a_json_string_is_not_streamed() -> None:
    lead = "a plain line of the log in it\n" * 60
    text = json.dumps({"o": f"{lead}{PW}: |\n  {S}\n  {T}\nuser: al\n" + "more of it\n" * 60})
    stream = Holdback(GUARD, 256)
    out = "".join(stream.feed(text[i : i + 40]) for i in range(0, len(text), 40))
    assert S not in out
    assert T not in out
    plain = json.dumps({"o": lead + "more of it\n" * 60})
    stream = Holdback(GUARD, 256)
    assert "".join(stream.feed(plain[i : i + 40]) for i in range(0, len(plain), 40))


@pytest.mark.parametrize(
    "head",
    [
        "$s = ConvertTo-SecureString @Q",
        "$s = ConvertTo-SecureString -String @Q",
        f"${PW} = ConvertTo-SecureString -AsPlainText:$true -Force @Q",
        f"${PW} = [string]@Q",
        f"New-X -{PW.title()} @Q",
        f"New-X -{PW.title()} (@Q",
        f"New-X -{PW.title()} (ConvertTo-SecureString @Q",
    ],
)
def test_more_here_strings_are_hidden(head: str) -> None:
    for quote in "\"'":
        text = f"{head}\n{S}\n{T}\nQ@ -AsPlainText -Force\n".replace("Q", quote)
        _hidden(text)
        _hidden(json.dumps({"o": text}))


@pytest.mark.parametrize(
    "command",
    [
        f"read {PW} <<< `echo {S}`",
        f"{PW}=$(tr -d '\\n' <<< {S})",
        f'{PW}=$(jq -r ".a" <<< "{S}")',
        f"{PW}=$(cut -d' ' -f1 <<< '{S}')",
    ],
)
def test_a_literal_behind_a_quoted_option_is_hidden(command: str) -> None:
    _hidden(command + "\n")


def test_a_view_s_padding_makes_no_finding() -> None:
    inner = json.dumps({"o": f"{SECRET} = <<EOT\n"})
    for text in (inner, json.dumps({"r": inner})):
        shown, found = redact_text(text)
        assert len(found) == 1
        assert shown.endswith(text[text.index("EOT") + 5 :].lstrip("\\n")), shown
        assert GUARD.process(text).allowed


@pytest.mark.parametrize(
    "page",
    [
        html.escape(f"<{PW}>{S}</{PW}>"),
        html.escape(json.dumps({PW: S})),
        f"&#112;{PW[1:]}={S}",
        f"{PW}&#58; {S}",
    ],
)
def test_a_page_far_inside_json_in_json_is_hidden(page: str) -> None:
    fill = "an ordinary line of the log with words in it. " * 30
    inner = {"log": "a\nb", "key": "K-1", "a": fill, "page": page, "b": fill}
    _hidden(json.dumps({"content": [{"type": "text", "text": json.dumps(inner)}]}))


@pytest.mark.parametrize(
    "field",
    [
        f'<input type="{PW}" name="{PW}" value="@">',
        f'<input name="{PW}" value="@">',
        f'<input type="{PW}" name="{PW}" required value="@">',
        f'<input type="{PW}" required value="@">',
        f'<input type="{PW}" id="p" readonly="readonly" disabled value="@">',
        f'<input type="{PW}" data-x="1" aria-label="Sign in" tabindex="1" value="@">',
        '<input type="text" name="api_key" autofocus :class="wide" value="@">',
    ],
)
def test_a_page_with_a_filled_field_is_delivered_without_its_value(field: str) -> None:
    text = f"<p>Sign in</p>\n{field}\n"
    for shape in (text, json.dumps({"o": text}), json.dumps({"r": json.dumps({"o": text})})):
        for value in (S, "demo1234"):
            _hidden(shape.replace("@", value))
            guard = GUARD.process(shape.replace("@", value))
            assert guard.allowed
            assert value not in guard.text
            assert GUARD.process(guard.text).text == guard.text
    # A placeholder in front of a value hides none of it.
    _hidden(field.replace("@", f"[REDACTED:x] {S}"))


def test_a_skipped_attribute_is_not_a_value() -> None:
    _kept(f'<input type="{PW}" name="{PW}" required data-x="1" aria-label="Sign in">\n')
    _kept(f'<input type="{PW}" required>\n<input type="text" value="al">\n')
    _hidden(f'<field type="{PW}" default="{S}" label="x"/>\n')


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        (f"ssid: home\npsk: {S}\n", S),
        (f'network={{\n\tssid="home"\n\tpsk="{S}"\n}}\n', S),
        ("user: al\npin: 483920\n", "483920"),
    ],
)
def test_a_psk_or_a_pin_in_a_json_string_is_hidden(text: str, secret: str) -> None:
    for shape in (text, json.dumps({"o": text})):
        assert secret not in redact_text(shape)[0]
        assert secret not in DEFAULT_DLP.scan(shape, "output").text


@pytest.mark.parametrize(
    "line",
    [
        'TOKEN=$(jq -r ".data[0].token" <<< "$RESPONSE" | tr -d \'"\')',
        f"{PW.upper()}=$(tr -d '\\n' <<< \"$1\")",
        f'{PW.upper()}=$(cat /run/secrets/db | tr -d "\\n")',
    ],
)
def test_a_script_in_json_is_delivered(line: str) -> None:
    text = json.dumps({"o": f"cd /srv\n{line}\necho done\n"})
    guard = GUARD.process(text)
    assert guard.allowed
    assert GUARD.process(guard.text).text == guard.text


def test_a_command_in_backquotes_behind_a_here_string_is_kept() -> None:
    _kept("SECRET=$(base64 -d <<< `kubectl get secret x -o yaml`)\n")
    _kept(f"{PW.upper()}=$(cut -d: -f2 <<< `grep admin users.txt`)\n")
    _hidden(f"{PW.upper()}=$(base64 -d <<< {S} 2>/dev/null)\n")
    _hidden(f"{PW.upper()}={S}}}\n")
    _hidden(f"{PW.upper()}=[REDACTED:x]}}{S}\n")


@pytest.mark.parametrize(
    "attributes",
    [
        f'type="{PW}"|class="wide"|name="q"|value="@"',
        f'type="{PW}"|name="{PW}"|required|value="@"',
        f'type="{PW}"|name="{PW}"|data-1p-ignore|ngModel|checked|value="@"',
        f'type="{PW}"|className="wide"|onChange={{() => go()}}|defaultValue="@"',
        f'type="{PW}"|value={{"@"}}',
        f"type={PW}|id=p|value=@",
        f'class="x"|value="@"|type="{PW}"|name="{PW}"',
        f'value="@"|name="{PW}"',
        'id="api_key"|name="q"|type="text"|value="@"',
    ],
)
def test_a_filled_field_is_hidden_however_it_is_laid_out(attributes: str) -> None:
    for gap in (" ", "\n  ", "\r\n\t", "\n"):
        text = f"<p>Sign in</p>\n<input {attributes.replace('|', gap)} />\n".replace("@", S)
        _hidden(text)
        _hidden(json.dumps({"o": text}))


@pytest.mark.parametrize(
    "tag",
    [
        f'<input\n  type="{PW}"\n  name="{PW}"\n  autoCorrect="off"\n  value=""\n/>',
        f'<input\n  type="{PW}"\n  value={{user.pw || ""}}\n  onChange={{(e) => go(e.target.value)}}\n/>',
        f'<input type="{PW}" class="wide" value="${{user.pw}}">',
        f'<button type="submit" value="Continue" name="reset_{PW}">Go</button>',
        f'<label for="{PW}">Pick</label><option value="weekly">Weekly</option>',
        f'<input type="{PW}" name="{PW}">\n<input\n  type="text"\n  value="alice"\n>',
    ],
)
def test_a_tag_with_no_password_in_it_is_kept(tag: str) -> None:
    assert redact_text(tag)[0] == tag
    assert DEFAULT_DLP.scan_args({"x": tag}, "http").action is None


def test_many_tags_are_read_in_linear_time() -> None:
    with cpu_budget(4):
        redact_text((f'<a type="{PW}" ' + "value= " * 280) * 100)
        redact_text("<a id=" * 33_000)


@pytest.mark.parametrize(
    "text",
    [
        f'var c = @"Server=db1;{PW.title()}=""~"";User=al";\n',
        f's = "{PW}=""~"""\n',
        f'id,html\n1,"<input {PW}=""~"" id=""x"">"\n',
        f'id,cfg\n1,"{PW}: ""~"""\n',
        f'id,data\n1,"{{""{PW}"": [""~""]}}"\n',
        f"INSERT INTO t VALUES ('{PW}=''~'' x');\n",
    ],
)
def test_a_doubled_value_behind_a_bare_name_may_start_with_a_mark(text: str) -> None:
    for lead in ("", *"#/.&>)}"):
        _hidden(text.replace("~", lead + S))


def test_an_empty_string_before_another_in_code_is_kept() -> None:
    for code in (
        f'x = f({PW}="") + g(name="", host="db1")\n',
        f'<Login {PW}=""/><Title text=""/>\n',
        f'{{{PW}: ""}}, {{name: "", host: "db1"}}\n',
    ):
        _kept(code)
        _kept(json.dumps({"o": code}))


@pytest.mark.parametrize(
    "table",
    [
        f"id,user,{PW}\n0,al,{S}\n1,bo,{T}\n",
        f"id\tuser\t{PW}\n0\tal\t{S}\n1\tbo\t{T}\n",
        f"| user | {PW} |\n|---|---|\n| al | {S} |\n| bo | {T} |\n",
    ],
)
def test_a_table_in_json_in_single_quotes_is_hidden(table: str) -> None:
    said = json.dumps({"stdout": table, "code": 0})
    for text in (
        f"curl -d '{said}' http://x/y\n",
        f"INSERT INTO runs VALUES (1, '{said}');\n",
        f"  result.json: '{said}'\n",
    ):
        _hidden(text)
        _hidden(json.dumps({"o": text}))
    more = json.dumps({"a": "one\ntwo\n", "b": "your token\n"})
    _kept(f"curl -d '{more}' db1\n")


@pytest.mark.parametrize(
    ("first", "second"), [(PW, "api_key"), ("token", "secret"), (SECRET, "refresh_token")]
)
def test_two_credentials_in_a_json_string_are_delivered_redacted(first: str, second: str) -> None:
    for end in ("\n", "\r\n"):
        for tail in (
            f"port: 5{end}",
            f"done, 3 of 3{end}",
            "",
            f"db_{first}: {S}{end}db_{second}: {T}{end}port: 5{end}",
        ):
            text = {"stdout": f"{first}: {S}{end}{second}: {T}{end}{tail}", "code": 0}
            _delivered(json.dumps({**text, "stdout": f"host: db1{end}{text['stdout']}"}))
            for shape in (
                json.dumps(text),
                json.dumps(text, indent=2),
                json.dumps({"r": json.dumps(text)}),
                repr(text),
            ):
                _delivered(shape)
    for value in (f"({S})", f' "{S}"', f', "{S}"', f' + "{S}"', f' f("{S}")'):
        _hidden(f"{first}: [REDACTED:x] [REDACTED:y]{value}\n")
