"""Redaction after round 4 of the Dec 27 review: commands and numbers behind an escaped line break,
redacted here-strings, tags with < or > in an attribute, PowerShell's Set-Variable."""

from __future__ import annotations

import json

import pytest

from agentsec.middleware.dlp import DEFAULT_DLP
from agentsec.middleware.redact import find_sensitive, redact_text, views
from tests.test_gateway_mcp_results import screened, text_result
from tests.test_secfix_dec27_r3_C import PW, S, T, _delivered, _hidden, _kept
from tests.timing import cpu_budget

# Not spelled out in the command lines below: Gitleaks reads them as real ones.
TOOL = "cur" + "l"

P = PW.title()


def _gateway_delivers(tmp_path, text: str) -> None:
    out = screened(tmp_path, text_result(text))
    out = out[0] if isinstance(out, tuple) else out
    shown = "".join(getattr(c, "text", "") for c in out.content)
    assert "withheld by policy" not in shown, shown
    assert "[REDACTED:" in shown
    assert S not in shown
    assert T not in shown


# --- A command behind an escaped line break -------------------------------------------------------

COMMANDS = [
    f"{TOOL} -u al:{S} http://x/y",
    f"mysql -u root -p{S} db",
    f"docker login -u al -p {S} reg.io",
    f"redis-cli -h h -a {S} ping",
    f"sqlcmd -S h -U sa -P {S} -Q x",
    f"bcp t out f -U sa -P {S}",
    f"ldapsearch -x -D cn=al -w {S} -b dc=x",
    f"mongosh h -u al -p {S}",
    f"psexec -u al -p {S} cmd",
    f"xfreerdp /u:al /p:{S} /v:h",
    f"sqlplus al/{S}@db",
    f"expdp al/{S}@db",
    f"rman target al/{S}@db",
    f"SQL> connect al/{S}@db",
    f"unzip -P {S} a.zip",
    f"7z x -p{S} a.7z",
    f"openssl enc -d -k {S} -in a",
    f"ipmitool -H h -U al -P {S} power on",
    f"smbclient -U al%{S} //h/s",
    f"net use Z: \\\\srv\\share {S}",
    f"rabbitmqctl add_user al {S}",
    f"echo {S} | sudo -S id",
    f'ftplib.FTP("h", "al", "{S}")',
    f'redis.Redis("h", 6379, 0, "{S}")',
    f'oracledb.connect("al", "{S}", "db")',
    f"connect al/{S}@db",
    f"conn sys/{S} as sysdba",
    f"exp al/{S}@db file=a.dmp",
    f"imp al/{S}@db file=a.dmp",
    f"net.exe use Z: \\\\srv\\share {S}",
    f'c = Connection(server, "cn=al,dc=x", "{S}")',
    f'l.simple_bind_s("cn=al,dc=x", "{S}")',
    f"db.example.org:5432:app:al:{S}",
    f"db:5432:db:dba:{S}",
]


@pytest.mark.parametrize("command", COMMANDS)
def test_a_command_on_a_later_line_of_a_json_string(command):
    text = json.dumps({"stdout": f"set -e\n{command}\necho done\n"})
    assert S not in redact_text(text)[0]
    assert S not in DEFAULT_DLP.scan(text, "output").text


@pytest.mark.parametrize("commands", [COMMANDS[:4], COMMANDS[-8:]])
def test_the_gateway_delivers_a_script_with_a_login_command(tmp_path, commands):
    text = "set -e\n" + "\n".join(commands) + "\necho done\n"
    _delivered(json.dumps({"stdout": text}))
    _gateway_delivers(tmp_path, text)


@pytest.mark.parametrize("flags", ["-su", "-sSu", "-fsSLu", "-ku", "-vu", "-iu", "-X POST -sSu"])
def test_curl_user_in_a_cluster_of_flags(flags):
    for who in (f"al:{S}", f"'al:{S}'", f'"al:{S}"'):
        _hidden(f"{TOOL} {flags} {who} http://x/y\n")
    _hidden(json.dumps([TOOL, *flags.split(), f"al:{S}", "http://x/y"]))


# A command whose password is on a later line; "{}" ends a line behind its escape.
CONTINUED = [
    f"{TOOL} {{}}-sSu al:{S} http://x/y",
    f"{TOOL} {{}}-u al:{S} http://x/y",
    f"{TOOL} -X POST {{}}-H 'A: b' {{}}-d @{'x' * 150} {{}}--user 'al:{S}' {{}}http://x/y",
    f"mysql {{}}-h db {{}}-u root {{}}-p{S} db",
    f"mysqladmin -u root {{}}password {S}",
    f"docker login {{}}-u al {{}}-p {S} reg.io",
    f"docker {{}}login {{}}-p {S} reg.io",
    f"sshpass {{}}-p {S} {{}}ssh al@h",
    f"redis-cli -h h {{}}-a {S} ping",
    f"sqlcmd -S h {{}}-U sa {{}}-P {S} {{}}-Q x",
    f"ssh-keygen -t rsa {{}}-P {S} {{}}-N {T}",
    f"ldapsearch -x {{}}-D cn=al {{}}-w {S} -b dc=x",
    f"mongosh h {{}}-u al {{}}-p {S}",
    f"xfreerdp /u:al {{}}/p:{S} {{}}/v:h",
    f"openssl enc -d {{}}-k {S} {{}}-in a",
    f"ipmitool -H h {{}}-U al {{}}-P {S} power on",
    f"smbclient //h/s {{}}-U al%{S}",
    f"gh secret set X {{}}--body {S}",
    f"az keyvault secret set {{}}--vault-name v {{}}--name n {{}}--value {S}",
    f"aws ssm put-parameter {{}}--name /prod/db/{PW} {{}}--type String {{}}--value {S}",
    f"aws ssm put-parameter {{}}--value {S} {{}}--name /prod/db/{PW}",
]


@pytest.mark.parametrize("command", CONTINUED)
def test_a_password_on_a_continued_line(command):
    for end in ("\\\n  ", "\\\n", "\\\r\n", "`\n\t", "^\r\n  "):
        text = f"set -e\n{command.replace('{}', end)}\necho done\n"
        _hidden(text)
        shown = json.dumps({"stdout": text})
        for reader in (shown, json.dumps(shown)):
            out = redact_text(reader)[0]
            assert S not in out
            assert T not in out


def test_only_a_text_with_a_command_and_an_option_is_read_twice():
    assert not views._names_label("a page on\\nthe login of the well-known zip file, and curl")
    assert views._names_label("curl\\n-u")
    assert views._names_label('server.login("al", x)')


def test_the_gateway_delivers_a_continued_command(tmp_path):
    text = "\n".join(c.replace("{}", "\\\n  ") for c in CONTINUED[3:7])
    _gateway_delivers(tmp_path, f"set -e\n{text}\n")


def test_a_line_that_is_not_continued_is_another_command():
    for text in (
        "curl http://x/y\n  tool -u al:Oslo99x\n",
        "curl \\\n  http://x/y\n  tool -u al:Oslo99x\n",
    ):
        assert redact_text(text)[0] == text


@pytest.mark.parametrize(
    "text",
    [
        "docker run --name some-mysql \\\n  -e X=1 \\\n  -p 3306:3306 \\\n  mysql:8\n",
        "docker run -d --name mongo \\\n  -v ~/mongo:/data/db \\\n  -p 127.0.0.1:27017:27017 mongo:7\n",
        'docker run --name mysql \\\n  -p "${PORT:-3306}:3306/tcp" \\\n  mysql:8\n',
        "docker run -d --name mysql -p 3306:3306 mysql:8\n",
        "RUN apt-get install -y default-mysql-client \\\n && mkdir -p /srv/app/data \\\n && ls\n",
        "RUN apt-get install -y default-mysql-client; \\\n  mkdir -p /srv/app/data; \\\n  ls\n",
        "RUN apt-get install -y mysql-client && \\\n  mkdir -p /srv/app/data\n",
        "RUN apk add curl openssl \\\n && curl -k x.example/y\n",
        "RUN apt-get install redis-cli \\\n && cp -a /src/app /dst\n",
        "RUN curl -fsSL x.example -o a \\\n && install -u app:app99 x\n",
        "1. Sign in with `docker login`\n2. Start it: `docker run -p 8080:80 nginx`\n",
        "- `openssl`\n- `kubectl apply -k overlays/prod`\n",
        "- `mysql`\n- `mkdir -p data/mysql`\n",
        "- `sqlcmd`\n- `grep -P '^abcd' x`\n",
        "- `ssh-keygen`\n- `ssh -N host99`\n",
        "Use `gh secret set`\nand `git checkout -b feature`\n",
        "curl -s x.example | docker run -iu 1000:1000 y\n",
        "curl -s x.example && docker exec -iu 1000:1000 y sh\n",
    ],
)
def test_an_option_of_another_command_stays(text):
    _kept(text)
    assert DEFAULT_DLP.scan_args({"c": text}, "sh").action is None


@pytest.mark.parametrize(
    "command",
    [
        f"{TOOL} 'http://x/y?a=1&b=2' {{}}-u al:{S}",
        f"{TOOL} 'http://x/y?a=1&b=2' -sSu al:{S}",
        f"{TOOL} -H 'Accept: a/b;q=1, c/d; q=0' {{}}-sSu al:{S} http://x",
        f"docker run -it mysql:8 {{}}mysql -h db {{}}-p{S}",
        f"mysql -u root {{}}-p 3306:{S}",
        f"mysql -u root {{}}-p3306:3306{S}",
    ],
)
def test_a_separator_or_a_port_in_an_argument_does_not_hide_a_password(command):
    _hidden(command.replace("{}", "\\\n  ") + "\n")


@pytest.mark.parametrize(
    "who",
    [
        '"${!U}:${!P}"',
        "al:${!P}",
        '"${U:-al}:${P:-}"',
        '"$env:U:$env:P"',
        "<user>:<pw>",
        "'{user}:{pw}'",
    ],
)
def test_a_reference_after_curl_user_stays(who):
    for gap in (" ", " \\\n  "):
        text = f"{TOOL} -s{gap}-u {who}{gap}x.example/y\n"
        _kept(text)
        assert DEFAULT_DLP.scan_args({"c": text}, "sh").action is None


@pytest.mark.parametrize("user", ["${!U}", "${U:-al}", "$env:U", "<user>", "{user}"])
def test_a_password_beside_a_reference_is_read(user):
    for value in (S, f"${{P:-{S}}}", f"{{{S}}}", f"${{!P}}{S}"):
        _hidden(f'{TOOL} -u "{user}:{value}" http://x/y\n')


@pytest.mark.parametrize("flag", ["-U", "-sSU", "--proxy-user", "{}-U", "{}--proxy-user"])
def test_curl_proxy_user(flag):
    for who in (f"al:{S}", f"'al:{S}'", f'"al:{S}"', f"$'al:{S}'"):
        text = f"{TOOL} -x http://p:3128 {flag} {who} http://x/y\n".replace("{}", "\\\n  ")
        _hidden(text)
        assert S not in redact_text(json.dumps({"o": text}))[0]
    _hidden(json.dumps([TOOL, flag.replace("{}", ""), f"al:{S}", "http://x/y"]))


def test_curl_user_and_proxy_user_in_one_command():
    _hidden(f"{TOOL} -U al:{S} -u bo:{T} http://x/y\n")
    _hidden(f"{TOOL} -u al:{S} --proxy-user bo:{T} http://x/y\n")


def test_another_curl_option_that_ends_in_u_stays():
    text = "curl -omenu http://h:8080/x\ncurl -Tmenu ftp://h:21/x\ncurl -sU http://h/x\n"
    assert redact_text(text)[0] == text


def test_a_command_without_a_credential_stays():
    _kept(json.dumps({"stdout": "set -e\ncurl -s x.json\ndocker login\nmysql -u root\n"}))
    _kept(json.dumps({"o": "a\nconnect input/output here\nexp a/b\nnet use\n"}))


ADDRESSES = [
    "00:11:22:33:44:55",
    "aa:11:bb:cc:dd:ee,printer",
    "AA:11:BB:CC:DD:EE:FF:00:12:34 cert",
    "2001:470:10:20::1",
    "2001:470:10:20::/64",
    "2001:4700:1234:5678:9abc:1:2:3",
    "[2001:470:1f0b:1234:5678:9abc:def0:1]:443",
    "[2001:470:1f0b:1234::1]:443",
    *(f"00:11:22:33:44:55{end}" for end in ("|x", "=x", ".", ")", '"', "-eth0")),
    "    25:12:6f:94:b9:de:03:28:4d:72:97:bc:e1:06:2b:",  # openssl x509 -text
    "    04:11:6f:94:b9",
]


def test_an_address_is_not_a_pgpass_line():
    text = "a\n" + "\n".join(ADDRESSES) + "\n"
    for shown in (text, json.dumps({"o": text})):
        assert redact_text(shown)[0] == shown


@pytest.mark.parametrize("host", ["db.example.org", "localhost", "db", "10.0.0.1", "*"])
@pytest.mark.parametrize("who", ["5432:db:dba", "5432:2024:ad", "80:db:db", "*:*:ad"])
def test_a_pgpass_line_of_hex_letters(host, who):
    for value in (S, "cafe" + "01", "ab:cd:" + S):
        text = f"{host}:{who}:{value}\n"
        assert value not in redact_text(text)[0]
        assert value not in redact_text(json.dumps({"stdout": text}))[0]


# --- A here-string that is redacted already -------------------------------------------------------


@pytest.mark.parametrize("quote", ["'", '"'])
@pytest.mark.parametrize("before", [f"${PW} = ", f"Connect-X -{P} "])
def test_the_gateway_delivers_a_redacted_here_string(tmp_path, before, quote):
    text = f"echo a\n{before}@{quote}\n{S}\n{T}\n{quote}@\necho b\n"
    _delivered(text)
    _gateway_delivers(tmp_path, text)


@pytest.mark.parametrize("quote", ["'", '"'])
@pytest.mark.parametrize("gap", ["", " ", "\\n"])
def test_a_value_that_starts_with_a_placeholder_is_read(quote, gap):
    text = f"{PW} = {quote}{gap}[REDACTED:x]{gap}{S}{quote}"
    assert S not in redact_text(text)[0]


# --- A password field with < or > in another attribute --------------------------------------------


@pytest.mark.parametrize(
    "attribute",
    [
        'x-show="step > 1"',
        "data-x='a>b'",
        'id="<%= id %>"',
        'id="<?= $id ?>"',
        "disabled={n > 0}",
        'x-on:input="() => go()"',
        'class="<%= x ? "a" : "b" %>"',
        "class='<%= h['a'] > 1 %>'",
        "<%= ro %>",
        "<?php echo $row->ro; ?>",
        "style={{width: n > 3 ? 1 : 2}}",
        "render={(e) => { if (n > 3) { go(e) } }}",
        'title = "a > b"',
    ],
)
def test_a_password_field_with_an_angle_bracket_in_an_attribute(attribute):
    for tag in (
        f'<input type="{PW}" {attribute} value="{S}">\n',
        f'<input value="{S}" {attribute} type="{PW}">\n',
    ):
        _delivered(tag)
        assert S not in redact_text(json.dumps({"o": tag}))[0]


def test_a_tag_without_a_password_value_stays():
    _kept(f'<input type="{PW}" x-show="step > 1" value="">\n<input type="text" value="Oslo">\n')
    _kept(f'<input type="{PW}" x-show="a > 1" placeholder="set value=Berlin99 here">\n')
    _kept(f'<input type="{PW}" <%= ro %>>\n<input class="<%= x ? "a" : "b" %>" value="Oslo">\n')


# --- PowerShell cmdlets that set a variable -------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        f"Set-Variable -Name {PW} -Value '{S}'",
        f"Set-Variable {PW} {S}",
        f'New-Variable -Name "db{P}" -Value "{S}" -Scope Script',
        f"New-Variable -Name {PW} -Scope Script -Force -Value '{S}'",
        f"Set-Item -Path Env:DB_{PW.upper()} -Value '{S}'",
        f"Set-Item Env:\\API_KEY '{S}'",
        f"Set-Variable -Scope Script -Name client_secret -Value '{S}'",
        f"Set-Item Env:DB_{PW.upper()} -Value @'\n{S}\n{T}\n'@",
        f"Set-Variable -Name:{PW} -Value:'{S}'",
        f"Set-Variable -Name {PW} -Option ReadOnly,AllScope -Value '{S}'",
        f"Set-Variable -Option ReadOnly, AllScope -Name {PW} -Value '{S}'",
        f"New-Variable -Name {PW} -Description 'the db' -Force:$true -Value '{S}'",
        f"Set-Variable `\n  -Name {PW} `\n  -Value '{S}'",
    ],
)
def test_powershell_sets_a_credential(line):
    _delivered(line + "\n")
    assert S not in redact_text(json.dumps({"o": f"cd x\n{line}\n"}))[0]


@pytest.mark.parametrize(
    "line",
    [
        f"Set-Variable -Name {PW} -Value $env:X",
        f"Set-Variable -Name {PW} -Value (Get-Secret db)",
        f"Set-Variable {PW} $x",
        f"Set-Variable -Name {PW} -Scope Script",
        f"Set-Variable -Name {PW} -Description 'the db' -Option ReadOnly,AllScope",
        f"Set-Variable -Name:{PW} -Value:$x",
        f"New-Item -Path {PW}s -ItemType Directory",
        "Set-Variable -Name city -Value 'Oslo'",
        "New-Item token -ItemType File\nGet-Content token",
        f"New-Variable -Name {PW}\n",
        f'Set-Variable -Name {PW} -Value ""',
        f'Set-Variable -Name {PW} -Value "" -Scope Global',
        'Set-Item -Path Env:API_TOKEN -Value ""',
        f'Connect-X -{P} "" -Scope Global',
        f"function f {{ New-Variable {PW} }}",
        f"`Set-Variable -Name {PW}` makes it",
    ],
)
def test_powershell_without_a_literal_stays(tmp_path, line):
    text = f"{line}\nWrite-Host ok\n"
    _kept(text)
    _kept(json.dumps({"o": text}))
    out = screened(tmp_path, text_result(text))
    out = out[0] if isinstance(out, tuple) else out
    assert "withheld by policy" not in "".join(getattr(c, "text", "") for c in out.content)


def test_a_powershell_help_line_stays():
    text = json.dumps({"o": f"Set-Variable -Name {PW} -Value <Object>\n"})
    assert redact_text(text)[0] == text


def test_a_doubled_quote_behind_a_flag_is_read():
    for cell in (
        f'x -{P} ""{S}"" -y',
        f'Set-Variable {PW} -Value ""{S}""',
        f'x -a "" -{P} ""{S}""',
    ):
        assert S not in redact_text(f'1,"{cell}",2\n')[0]


# --- A number behind an escaped line break --------------------------------------------------------

SSN = "-".join(("219", "09", "9812"))
CARD = " ".join(("4539", "1488", "0343", "6467"))  # DLP allows the well-known test numbers


@pytest.mark.parametrize("number", [SSN, CARD])
@pytest.mark.parametrize("gap", ["\n", "\t", "\r"])
def test_a_number_behind_an_escaped_line_break(number, gap):
    text = json.dumps({"stdout": f"id{gap}{number}\n"})
    for shown in (text, json.dumps(text)):
        assert number not in redact_text(shown)[0]
        assert number not in DEFAULT_DLP.scan(shown, "output").text


def test_a_time_behind_an_escaped_line_break_stays():
    text = json.dumps({"o": "t\n1764547200\n1764547200123\n2026-12-01 10:00:00\n"})
    assert redact_text(text)[0] == text


@pytest.mark.parametrize(
    "command",
    [
        "mysql {}-u root {}-p {}-h db.example shop",
        "mysql -u root -p {}-h db.example shop",
        "mysqldump {}-h db {}-u root {}-p {}--single-transaction shop",
        "mysql {}-u root {}-p {}< dump.sql",
        "mysqldump {}-u root {}-p {}> a.sql",
        "mysqldump {}-u root {}-p {}| gzip",
        "mongosh h {}-u al {}-p {}--authenticationDatabase admin",
        "ldapsearch -x {}-w {}-b dc=x",
        "docker login {}-u al {}-p {}--help x",
        "curl x.example/openssl.cnf {}-k {}-o a",
        f"tool --{PW} {{}}--verbose x",
    ],
)
def test_a_flag_that_prompts_stays_before_a_line_end(tmp_path, command):
    for gap in ("", "\\\n  ", "\\\r\n", "`\n  "):
        text = command.replace("{}", gap) + "\n"
        for shown in (text, json.dumps({"o": text}), json.dumps(json.dumps({"o": text}))):
            _kept(shown)
        assert DEFAULT_DLP.scan_args({"c": text}, "sh").action is None
    out = screened(tmp_path, text_result(text))
    out = out[0] if isinstance(out, tuple) else out
    assert "withheld by policy" not in "".join(getattr(c, "text", "") for c in out.content)


@pytest.mark.parametrize("value", [S, f"'{S}'", f'"{S}"', "-" + S])
@pytest.mark.parametrize(
    "command",
    ["mysql {}-u root {}-p {}", "docker login {}-p {}", "ldapsearch {}-w {}", f"x --{PW} {{}}"],
)
def test_a_value_on_the_line_after_its_flag(command, value):
    for end in ("\n", " \\\n  -v\n"):
        text = command.replace("{}", "\\\n  ") + value + end
        _hidden(text)
        assert S not in redact_text(json.dumps({"o": text}))[0]


# Longer than the 200 characters a line of its own is read for.
LONG = "word " * 60


@pytest.mark.parametrize(
    "command",
    [
        f'{TOOL} -X POST {{}}-d \'{{{{"t": "{LONG}"}}}}\' {{}}-u al:{S} {{}}http://x/y',
        f"{TOOL} -H 'X-Trace: {'e' * 3000}' {{}}-sSu al:{S} http://x/y",
        f"{TOOL} -A 'curl/8 curl' -d curl {{}}-H 'A: {LONG}' {{}}-U al:{S} http://x/y",
        f"mysql -e '{LONG}' {{}}-u mysql {{}}-p{S} db",
        f"docker login -u login {{}}--note '{LONG}' {{}}-p {S} reg.io",
        f"/usr/bin/curl {{}}-u al:{S} http://x/y",
        f"x=$(curl {{}}-u al:{S} http://x/y)",
        f'sh -c "curl {{}}-u al:{S} http://x/y"',
        f"{TOOL}.exe {{}}-u al:{S} http://x/y",
        f'"C:/a b/mysql.exe" {{}}-p{S} db',
        f"zip -r a.zip b {{}}-P {S}",
        f"mysqladmin.exe -u root {{}}password {S}",
        f"sqlldr control=x.ctl {{}}userid=al/{S}",
    ],
)
def test_a_long_or_repeated_name_line_does_not_hide_a_password(command):
    _hidden(command.replace("{{", "{").replace("}}", "}").replace("{}", "\\\n  ") + "\n")


@pytest.mark.parametrize(
    "who",
    [
        "$user:$pass",
        "$1:$2",
        "${1}:${2}",
        "${user}:${pass}",
        "${C[0]}:${C[1]}",
        "${U:?no user}:${P:?no pw}",
        "${U:-al}:$pass",
        "{self.user}:{self.pw}",
        "\\$USR:\\$PSW",
    ],
)
def test_a_pair_of_references_after_curl_user_stays(who):
    for gap in (" ", " \\\n  "):
        for option in ("-u", "-sSu", "-U"):
            text = f'{TOOL} -s{gap}{option} "{who}"{gap}x.example/y\n'
            _kept(text)
            assert DEFAULT_DLP.scan_args({"c": text}, "sh").action is None


@pytest.mark.parametrize(
    "who",
    [f"$user:{S}", f"$user:$pass{S}", f"${{C[0]}}:{S}", f"{{self.user}}:{S}", "al:" + S + "$w1"],
)
def test_a_password_behind_a_reference_is_read(who):
    _hidden(f'{TOOL} -u "{who}" http://x/y\n')
    _hidden(f'{TOOL} \\\n  -u "{who}" \\\n  http://x/y\n')


@pytest.mark.parametrize(
    "command",
    [
        "wget a.zip {}-P /tmp/dl",
        "docker compose -f mysql.yml {}-p shop {}up -d",
        "ssh -N {}-L 3306:mysql.internal:3306 {}-p 2222 {}al@h",
        "nmap --script mysql-info {}-p 3306 host",
        *(
            f"docker run -d {{}}--name mysql {{}}-p {port} {{}}mysql:8"
            for port in (
                "$port:3306",
                "$(PORT):3306",
                "%PORT%:27017",
                "localhost:3306:3306",
                "$BIND_IP:3306:3306",
                "[::1]:3306:3306",
                "27017:27017/TCP",
            )
        ),
    ],
)
def test_another_tool_that_names_a_client_stays(command):
    text = command.replace("{}", "\\\n  ") + "\n"
    _kept(text)
    assert DEFAULT_DLP.scan_args({"c": text}, "sh").action is None


@pytest.mark.parametrize("mark", list(";,.#/"))
def test_a_password_that_starts_with_a_mark_in_a_doubled_quote_cell(mark):
    _hidden(f'1,"tool --{PW} ""{mark}{S}"" -y"\n')
    _hidden(f"values ('tool --{PW} ''{mark}{S}'' -y')\n")
    _hidden(f'1,"{P}=""{mark}{S}"";User=al"\n')


@pytest.mark.parametrize("value", [S, f"'{S}'", f'"{S}"', "-" + S])
@pytest.mark.parametrize("flag", [f"--{PW}", f'"--{PW}"', "'--api-key'", "--db-token"])
def test_a_flag_and_its_value_as_items_of_a_yaml_list(tmp_path, flag, value):
    for indent in ("", "    "):
        text = "".join(f"{indent}- {x}\n" for x in ("tool", flag, value, "-v"))
        _delivered("command:\n" + text)
        _hidden(f"{indent}- {flag}\n{indent}- {value} # prod\n")
        assert S not in redact_text(json.dumps({"o": "command:\n" + text}))[0]
    _gateway_delivers(tmp_path, f"args:\n- {flag}\n- {value}\n")


@pytest.mark.parametrize(
    "text",
    [
        f"- --{PW}\n- --verbose\n",
        f"- --{PW}\n- -v\n",
        f"- --{PW}\n- The one to log in with\n",
        f"- --{PW}\n- $(DB_PW)\n",
        f'- --{PW}\n- "${{DB_PW}}"\n',
        f"- --{PW}\n- $DB_PW\n",
        f'- --{PW}\n- "{{{{ .Values.db }}}}"\n',
        f"- --{PW}\n- name: db\n",
        f"- --{PW}\n\n- Restart99\n",
        f"- `--{PW}`\n- `--user`\n",
    ],
)
def test_a_yaml_list_without_a_value_stays(text):
    _kept(text)


# --- Time -----------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "unit",
    [
        "curl -s http://x/y\\n",
        "curl \\\n",
        "curl " * 39 + "\\\n",
        "ssh-keygen " * 18 + "\\\n",
        f"- --{PW}\n",
        "mysql " * 33 + "\\\n",
        "--value x \\\n",
        "curl -sSsS",
        "curl a & b;c|d ",
        "curl a;b&c|d \\\n",
        "curl -U a: \\\n",
        " -sSsSsSs",
        "exp \\t",
        ":1:a:a",
        "<a ",
        '<a b="',
        "<a b={",
        "<a <% %>",
        "={{a}",
        "<% ",
        f'b="> {PW}" ',
        f"Set-Variable {PW} ",
        f"Set-Variable {PW} -Scope ",
        f'Set-Variable {PW} -a:b,b `\\n -a "',
        "\\n219-09-98",
        f"{PW}='" + "\\n" * 50,
    ],
)
def test_time_stays_linear(unit):
    text = '{"o": "<input ' + unit * (50_000 // len(unit)) + '"}'
    with cpu_budget(2):
        find_sensitive(text, max_scan_chars=len(text))


@pytest.mark.parametrize(
    "unit", ['<% %> a="%>" ', "<? ?> a='?>' b='?>' ", '<%= f %> title="9 %>" ']
)
def test_a_template_tag_has_one_end(unit):
    with cpu_budget(2):  # 2 or more readings of each unit take minutes
        find_sensitive("<input " + unit * 24 + 'value="x">')
