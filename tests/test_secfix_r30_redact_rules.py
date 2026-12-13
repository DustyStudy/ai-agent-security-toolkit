"""Review round 30: text-rule gaps in redact.py. Credential labels written as two words
(API Key, Secret access key), header-row tables from psql, MySQL, sqlite3, the AWS IAM console
CSV and HTML <th> rows, {name, value} pairs in HCL, YAML flow, helm --set, CloudFormation
shorthand and CLI --name/--value flags, sibling login commands and PowerShell credential
parameters, escaped pipes in table cells and <dt>/<dd> pairs, bracketed passwords on config
lines, and Unicode dashes and look-alike colons in SSNs, cards and assignments."""

from __future__ import annotations

import json
import time

import pytest

from agentsec.middleware.audit import AuditLogger, MemorySink
from agentsec.middleware.dlp import DEFAULT_DLP
from agentsec.middleware.redact import find_sensitive, redact_text
from agentsec.middleware.validators import OutputGuard
from tests.timing import BUDGET_SCALE

PW = "Sup3rS3cretPw"
HEX = "9f8e7d6c5b4a39281706f5e4d3c2b1a0"
SK = "k9Zt2" + "Qw8vXb/" + "Lm3Nf7Hc" + "Rp1Yd+Gs6" + "Ju4Ea0Tq" + "W5i"  # 40 chars
AKID = "AKIA" + "Q3VJ7XKZ" + "M2RT4WPL"
CARD = "4539" + "1488" + "0343" + "6467"


def _leaks(text: str, secret: str) -> list[str]:
    sink = MemorySink()
    AuditLogger(sink).log("tool_result", result=text)
    out = []
    if secret in redact_text(text, raw=True)[0]:
        out.append("redact_text")
    if secret in OutputGuard.default().process(text).text:
        out.append("output")
    if secret in json.dumps(sink.last_record()):
        out.append("audit")
    # Tool arguments block secrets; PII there is monitored by default.
    action = DEFAULT_DLP.scan_args({"cmd": text}, "t").action
    if action != "block" and not (secret[:3].isdigit() and action == "monitor"):
        out.append("tool_args")
    return out


LEAKS = {
    # [10] [35] two-word credential labels
    "api key prose": (f"Your API Key: {HEX}", HEX),
    "private key eq": (f"Private Key = {HEX}", HEX),
    "api key md row": (f"| API Key | {HEX} |", HEX),
    "master key": (f"Master Key: {HEX}", HEX),
    "auth key": (f"Auth Key = {HEX}", HEX),
    "secret access key title": (f"Secret Access Key: {SK}", SK),
    "secret access key console": (f"Secret access key: {SK}", SK),
    "secret key": (f"Secret key = {HEX}", HEX),
    "encryption key": (f"Encryption Key: {HEX}", HEX),
    "pass phrase": (f"Pass phrase: {PW}", PW),
    "aws console csv": (f"Access key ID,Secret access key\n{AKID},{SK}\n", SK),
    # [11] header-row tables
    "psql": (
        f" id | username |   password    \n----+----------+---------------\n  1 | deploy   | {PW}\n"
        "(1 row)\n",
        PW,
    ),
    "mysql": (
        "+----+---------------+\n| id | password      |\n+----+---------------+\n"
        f"|  1 | {PW} |\n+----+---------------+\n",
        PW,
    ),
    "sqlite3": (f"id|username|password\n1|deploy|{PW}\n", PW),
    "iam csv password": (
        "User name,Password,Access key ID,Secret access key,Console login link\n"
        f"deploy,{PW},{AKID},{SK},https://x.signin.aws.amazon.com/console\n",
        PW,
    ),
    "iam csv secret": (
        "User name,Password,Access key ID,Secret access key,Console login link\n"
        f"deploy,{PW},{AKID},{SK},https://x.signin.aws.amazon.com/console\n",
        SK,
    ),
    "csv trailing comma": (f"username,password,\ndeploy,{PW},", PW),
    "csv semicolon": (f"username;password\ndeploy;{PW}\n", PW),
    "csv extra cell": (f"username,password\ndeploy,{PW},extra\n", PW),
    "html th": (
        "<table><tr><th>user</th><th>password</th></tr>"
        f"<tr><td>deploy</td><td>{PW}</td></tr></table>",
        PW,
    ),
    # [12] {name, value} pairs outside JSON
    "hcl list": (f'environment = [\n  {{ name = "DB_PASSWORD", value = "{PW}" }},\n]', PW),
    "hcl block": (f'env {{\n  name  = "DB_PASSWORD"\n  value = "{PW}"\n}}', PW),
    "yaml flow": (f'env:\n- {{name: DB_PASSWORD, value: "{PW}"}}', PW),
    "yaml flow bare": (f"env:\n- {{name: DB_PASSWORD, value: {PW}}}", PW),
    "cfn shorthand": (
        "aws cloudformation create-stack --stack-name s --parameters "
        f"ParameterKey=DBPassword,ParameterValue={PW}",
        PW,
    ),
    "ssm put-parameter": (
        f"aws ssm put-parameter --name /prod/db/password --value {PW} --type SecureString",
        PW,
    ),
    "ssm value first": (f"aws ssm put-parameter --value {PW} --name /prod/db/password", PW),
    "az keyvault set": (
        f"az keyvault secret set --vault-name v --name db-password --value {PW}",
        PW,
    ),
    "gh secret set": (f"gh secret set DB_PASSWORD --body {PW}", PW),
    "secretsmanager": (f"aws secretsmanager create-secret --name x --secret-string {PW}", PW),
    "hcl value first": (f'{{ value = "{PW}", name = "DB_PASSWORD" }}', PW),
    "toml": (f'[[env]]\nname = "DB_PASSWORD"\nvalue = "{PW}"\n', PW),
    "ssm eq": (f"aws ssm put-parameter --name=/prod/db/password --value={PW}", PW),
    "helm set": (f"helm upgrade app ./c --set env[0].name=DB_PASSWORD,env[0].value={PW}", PW),
    "json nested": (
        json.dumps({"name": "DB_PASSWORD", "meta": {"a": {"b": 1}}, "value": PW}),
        PW,
    ),
    "json many fields": (
        json.dumps({"name": "DB_PASSWORD", **{f"f{i}": i for i in range(20)}, "value": PW}),
        PW,
    ),
    "yaml many keys": (
        "- name: DB_PASSWORD\n" + "".join(f"  k{i}: v\n" for i in range(6)) + f"  value: {PW}\n",
        PW,
    ),
    # [13] CLI credential flags
    "az login": (f"az login --service-principal -u app -p {PW} --tenant t", PW),
    "podman login": (f"podman login -u bot -p {PW} quay.io", PW),
    "oc login": (f"oc login https://api:6443 -u admin -p {PW}", PW),
    "helm registry login": (f"helm registry login r.io -u bot -p {PW}", PW),
    "ps securestring": (
        f'New-ADUser -Name x -AccountPassword (ConvertTo-SecureString "{PW}" -AsPlainText -Force)',
        PW,
    ),
    "ps password": (f'Set-Thing -Password "{PW}"', PW),
    "ps nuget": (f"Publish-Module -Name M -NuGetApiKey {HEX}", HEX),
    "gpg passphrase": (f"gpg --batch --passphrase {PW} -c f", PW),
    "sqlcmd": (f"sqlcmd -S db -U sa -P {PW}", PW),
    "secret-key flag": (f"tool --secret-key {PW}", PW),
    "ps colon": (f'Set-X -Password:"{PW}"', PW),
    "ps -String": (f'ConvertTo-SecureString -String "{PW}" -AsPlainText -Force', PW),
    "ps pipe": (f'"{PW}" | ConvertTo-SecureString -AsPlainText -Force', PW),
    "bcp": (f"bcp db.dbo.t out f.dat -S s -U u -P {PW}", PW),
    # [14] escaped pipe, <dt>/<dd>
    "md escaped pipe": (f"| Password | x7\\|{PW} |", PW),
    "dl": (f"<dl><dt>Password</dt><dd>{PW}</dd></dl>", PW),
    "dl pretty": (f"<dl>\n  <dt>Password:</dt>\n  <dd><code>{PW}</code></dd>\n</dl>", PW),
    "thead tbody": (
        "<table><thead><tr><th>User</th><th>Password</th></tr></thead>"
        f"<tbody><tr><td>deploy</td><td><code>{PW}</code></td></tr></tbody></table>",
        PW,
    ),
    "tsv header spaces": (f"User name\tPassword\ndeploy\t{PW}\n", PW),
    # [33] bracketed passwords on config lines
    "yaml bracket": ("db:\n  host: prod-db\n  password: a7)Kp[2x9Qm\n", "a7)Kp[2x9Qm"),
    "ini bracket": ("password=a7)Kp[2x9Qm", "a7)Kp[2x9Qm"),
    "spring bracket": ("spring.datasource.password=a7)Kp[2x9Qm", "a7)Kp[2x9Qm"),
    "subscript-like": ("db_password: r8[Tq.9!zW]", "r8[Tq.9!zW]"),
    "secret_key bracket": ("secret_key: k3y[Prod]-77", "k3y[Prod]-77"),
    "python closer then word": ("password = xK9-mP2(q!)Lz", "xK9-mP2(q!)Lz"),
    # [36] Unicode dashes and look-alike separators
    **{
        f"ssn {hex(ord(d))}": (f"SSN 219{d}09{d}9999", f"219{d}09{d}9999")
        for d in "\u2010\u2011\u2012\u2013\u2212"
    },
    **{
        f"card {hex(ord(d))}": (
            f"card {d.join(CARD[i : i + 4] for i in range(0, 16, 4))}",
            d.join(CARD[i : i + 4] for i in range(0, 16, 4)),
        )
        for d in "\u2011\u2013\u2212"
    },
    **{
        f"colon {hex(ord(c))}": (f"password{c} Tr0ub4dorZq9xLm", "Tr0ub4dorZq9xLm")
        for c in "\ua789\u2236\u02d0\u0589"
    },
    "equals a78a": ("password\ua78aTr0ub4dorZq9xLm", "Tr0ub4dorZq9xLm"),
}


@pytest.mark.parametrize("name", list(LEAKS))
def test_redacted_on_every_surface(name: str) -> None:
    text, secret = LEAKS[name]
    assert _leaks(text, secret) == [], name


def test_structured_and_text_agree_on_spaced_label() -> None:
    assert DEFAULT_DLP.scan_args({"API Key": HEX}, "t").action == "block"
    assert DEFAULT_DLP.scan_args({"cmd": f"API Key = {HEX}"}, "t").action == "block"


def test_iam_csv_keeps_user_and_link() -> None:
    text = LEAKS["iam csv password"][0]
    out = redact_text(text, raw=True)[0]
    assert "deploy" in out and "console" in out


# Benign text that must stay as it is.
BENIGN = [
    "password: get_secret(name)",
    'password = os.environ["X"]',
    "password = os.getenv(\n    'X'\n)",
    '"password": os.getenv(\n    "X"\n)',
    "token: secrets.token_hex(32)",
    "db_password: config.get(name)",
    "password = compute(a, b)",
    "The API key is shown once.",
    "Access key ID: shown below",
    "grep password | head",
    "a | b\n--- | ---\nx | y",
    "id|name\n1|deploy\n",
    "user,role\ndeploy,admin\n",
    " id | username \n----+----------\n  1 | deploy\n",
    "<table><tr><th>user</th><th>role</th></tr><tr><td>deploy</td><td>admin</td></tr></table>",
    'name = "DB_HOST"\nvalue = "db.internal"',
    "aws ssm put-parameter --name /prod/db/host --value db.internal",
    'name = "DB_PASSWORD"\nvalue_from = "arn"',
    "Set-Thing -Password $cred",
    "Set-Thing -PasswordNeverExpires $true",
    "docker login -u bot --password-stdin",
    "pages 10\u201312 and 2020\u20132024",
]


@pytest.mark.parametrize("text", BENIGN)
def test_benign_unchanged(text: str) -> None:
    assert redact_text(text, raw=True)[0] == text


def test_redaction_is_idempotent() -> None:
    for text, _ in LEAKS.values():
        once = redact_text(text, raw=True)[0]
        assert redact_text(once, raw=True)[0] == once


ADVERSARIAL = [
    "API Key " * 25_000,
    "name = password, " * 12_000,
    '{"name": "password", ' + '"a": {"b": {"c": 1}}, ' * 9_000,
    "--name /x/password " * 10_000,
    "-Password (" * 18_000,
    "id|password\n" * 16_000,
    "a,password,\n" * 16_000,
    "<tr><th>password</th>" * 9_000,
    "| Password | x\\|" * 12_000,
    "password: a(b[" * 14_000,
    "- {name: DB_PASSWORD, " * 9_000,
    "ParameterKey=DBPassword," * 8_000,
    "az login -p " * 16_000,
]


@pytest.mark.parametrize("text", ADVERSARIAL, ids=range(len(ADVERSARIAL)))
def test_linear_time(text: str) -> None:
    # CPU time of this thread, not wall time: a loaded CI runner must not decide it, and
    # quadratic cost at this size still takes far longer.
    start = time.thread_time()
    find_sensitive(text[:200_000], raw=True)
    assert time.thread_time() - start < 3.0 * BUDGET_SCALE
