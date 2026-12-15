"""Review round 29: credential shapes the text rules, DLP's structural walk and the audit
logger let through (Secrets Manager SecretString, table and {name, value} variants, terraform
outputs, whitespace-separated listings, adjacent literals, registry auth, header-row tables,
CLI and config forms), and audit-only gaps ({name, value} objects in structured data, JSON
labels hidden by duplicate keys, non-strict JSON, keys, and Python repr)."""

from __future__ import annotations

import base64
import json
import time
from dataclasses import dataclass
from typing import Any

import pytest

from agentsec.middleware.audit import AuditLogger, MemorySink
from agentsec.middleware.dlp import DlpPolicy
from agentsec.middleware.redact import redact_text
from agentsec.middleware.validators import DlpValidator, OutputGuard
from agentsec.sandbox import Policy, ToolGuard
from agentsec.types import ToolCall
from tests.timing import BUDGET_SCALE, cpu_budget

# Each 200k-char scan in test_new_rules_stay_linear: up to ~2.1 s CPU alone, up to ~7.1 s under
# pytest -n auto (24 workers); 8 s (x BUDGET_SCALE) keeps a 2x margin and a quadratic blowup
# still takes minutes.
_LINEAR = 8

PW = "Wq7!zR4pLm2#"
B64 = base64.b64encode(b"deploy:Xq7-Tr0ub4dor-Zebra-91").decode()
P = DlpPolicy.from_dict({})


def _leaks(text: str, secret: str) -> dict[str, bool]:
    sink = MemorySink()
    AuditLogger(sink).log("tool_result", output=text)
    return {
        "redact_text": secret in redact_text(text, raw=True)[0],
        "audit": secret in json.dumps(sink.last_record()),
        "tool_results": secret in OutputGuard([DlpValidator(P, "tool_results")]).process(text).text,
        "output": secret in OutputGuard.default().process(text).text,
    }


SM = {
    "ARN": "arn:aws:secretsmanager:us-east-1:111122223333:secret:prod/stripe-AbCdEf",
    "Name": "prod/stripe",
    "VersionId": "a1b2",
    "SecretString": PW,
    "VersionStages": ["AWSCURRENT"],
}

TEXT_CASES = {
    # [13] Secrets Manager
    "secretstring": json.dumps(SM, indent=2),
    "secretbinary": json.dumps({"Name": "x", "SecretBinary": PW}),
    # [14] HTML / Markdown table rows
    "td upper": f"<TABLE><TR><TD>Password</TD><TD>{PW}</TD></TR></TABLE>",
    "td bold label": f"<table><tr><td><b>Password</b></td><td>{PW}</td></tr></table>",
    "td code value": f"<tr><td>Password</td><td><code>{PW}</code></td></tr>",
    "td pretty": (
        f"<table>\n  <tr>\n    <td>Password</td>\n    <td>\n      {PW}\n    </td>\n"
        "  </tr>\n</table>"
    ),
    "td attrs": f'<tr><td class="k">Password</td>\n<td class="v"><span>{PW}</span></td></tr>',
    "md qualifier": f"| Field | Value |\n|---|---|\n| Admin password (default) | {PW} |",
    "md pipeless": f"Field | Value\n--- | ---\nPassword | {PW}",
    # [15] {name, value} variants
    "az keyvault": json.dumps(
        {
            "id": "https://kv1.vault.azure.net/secrets/db-password/0",
            "name": "db-password",
            "tags": {},
            "value": PW,
        },
        indent=2,
    ),
    "nested list between": json.dumps({"name": "DB_PASSWORD", "x": [1, 2], "value": PW}),
    "cfn": json.dumps([{"ParameterKey": "DBPassword", "ParameterValue": PW}]),
    "1password": json.dumps(
        {"fields": [{"id": "password", "type": "CONCEALED", "label": "password", "value": PW}]}
    ),
    "k8s comment": f"env:\n- name: DB_PASSWORD\n  # rotated\n  value: {PW}",
    "k8s other key": f"env:\n- name: DB_PASSWORD\n  description: db\n  value: {PW}",
    "hadoop xml": (
        "<property>\n  <name>javax.jdo.option.ConnectionPassword</name>\n"
        f"  <value>{PW}</value>\n</property>"
    ),
    # [17] terraform output -json, Azure DevOps variable groups
    "terraform": json.dumps(
        {"db_password": {"sensitive": True, "type": "string", "value": PW}}, indent=2
    ),
    "ado": json.dumps({"variables": {"DB_PASSWORD": {"isSecret": True, "value": PW}}}),
    # [18] whitespace-separated key and value
    "vault table": f"====== Data ======\nKey         Value\n---         -----\npassword    {PW}\nusername    admin",
    "dockerfile env": f"FROM x\nENV DB_PASSWORD {PW}\n",
    "setx": f'setx DB_PASSWORD "{PW}"',
    "tsv pair": f"password\t{PW}",
    # [19] adjacent literals
    "php define": f"define('DB_PASSWORD', '{PW}');",
    "setProperty": f'props.setProperty("password", "{PW}");',
    "SetEnvironmentVariable": f'Environment.SetEnvironmentVariable("DB_PASSWORD", "{PW}");',
    "setdefault": f'os.environ.setdefault("DB_PASSWORD", "{PW}")',
    # [36] header-row tables and CSV/TSV
    "md header": f"| username | password |\n|---|---|\n| deploy | {PW} |",
    "csv header": f"username,password\ndeploy,{PW}",
    "csv quoted": f'"Account","Login Name","Password"\n"db","deploy","{PW}"',
    "tsv header": f"username\tpassword\ndeploy\t{PW}",
    # [38] config and CLI forms
    "redis requirepass": f"bind 127.0.0.1\nrequirepass {PW}",
    "redis masterauth": f"masterauth {PW}",
    "wpa psk": f'network={{\n  ssid="corp"\n  psk="{PW}"\n}}',
    "set password for": f"SET PASSWORD FOR 'deploy'@'%' = '{PW}';",
    "keytool storepass": f"keytool -list -keystore ks.bin -storepass {PW}",
    "keytool keypass": f"keytool -genkey -alias a -keypass {PW} -dname CN=x",
    "redis-cli -a": f"redis-cli -h cache -a {PW} ping",
    "smbclient": f"smbclient //files/share -U deploy%{PW}",
    # [39] value before name
    "json reversed": json.dumps([{"value": PW, "name": "DB_PASSWORD"}]),
    "yaml reversed": f"- value: {PW}\n  name: DB_PASSWORD",
}


@pytest.mark.parametrize("name", list(TEXT_CASES))
def test_text_shapes_redacted_on_every_surface(name: str) -> None:
    leaks = _leaks(TEXT_CASES[name], PW)
    assert not any(leaks.values()), leaks


@pytest.mark.parametrize(
    "text",
    [
        json.dumps({"auths": {"registry.example.com": {"auth": B64}}}),  # Docker config.json
        "//registry.npmjs.org/:_auth=" + B64,  # npm
        f'req.Header.Set("Authorization", "Basic {B64}")',
        json.dumps({"auths": {"r": {"identitytoken": B64}}}),
    ],
)
def test_registry_auth_redacted(text: str) -> None:
    leaks = _leaks(text, B64)
    assert not any(leaks.values()), leaks
    assert P.scan_args({"content": text}, "write_file").blocked


def test_secretstring_structured() -> None:
    sm = {k: v for k, v in SM.items() if k != "ARN"}
    assert P.scan_args(sm, "t").action is not None
    texts = P.keyed_texts(sm)
    assert texts is not None and any(P.scan(t, "tool_results").action for t in texts)
    record = AuditLogger(MemorySink()).log("tool_result", result=sm)
    assert PW not in json.dumps(record)


V = "Sup3rS3cretPw"


def test_toolguard_request_record_redacts_name_value() -> None:
    sink = MemorySink()
    guard = ToolGuard(
        Policy.from_dict({"tools": {"http_request": {"args": {}}}}), audit=AuditLogger(sink)
    )
    decision = guard.authorize(
        ToolCall(
            "http_request",
            {
                "headers": [{"name": "X-Api-Key", "value": "9f8e7d6c5b4a39281706f5e4d3c2b1a0"}],
                "env": [{"name": "DB_PASSWORD", "value": V}],
                "param": {"Name": "/prod/db/password", "Value": V, "Type": "SecureString"},
            },
        )
    )
    assert not decision.allowed
    dumped = json.dumps(sink.records)
    assert V not in dumped
    assert "9f8e7d6c5b4a39281706f5e4d3c2b1a0" not in dumped


@pytest.mark.parametrize("log_content", [True, False])
@pytest.mark.parametrize(
    ("result", "secret"),
    [
        ({"containers": [{"env": [{"name": "DB_PASSWORD", "value": V}]}]}, V),
        ({"request": {"headers": [{"name": "Authorization", "value": "Basic " + B64}]}}, B64),
        ([{"Key": "DB_PASSWORD", "Value": V}], V),
        ([{"value": V, "name": "DB_PASSWORD"}], V),
        ({"headers": [{"name": "Authorization", "value": "Token " + V}]}, V),
        (
            {
                "log": {
                    "entries": [{"request": {"headers": [{"name": "Cookie", "value": "sid=" + V}]}}]
                }
            },
            V,
        ),
        ({"x": [{"name": "ssn", "value": "123456789"}]}, "123456789"),
        ([{"ParameterKey": "DBPassword", "ParameterValue": V}], V),
        ([{"label": "password", "value": V}], V),
    ],
)
def test_audit_structured_name_value(result: Any, secret: str, log_content: bool) -> None:
    record = AuditLogger(MemorySink(), log_content=log_content).log("tool_result", result=result)
    assert secret not in json.dumps(record)


def test_dlp_and_audit_agree_on_name_value() -> None:
    args = {"param": [{"ParameterKey": "DBPassword", "ParameterValue": V}]}
    assert P.scan_args(args, "t").blocked
    args = {"fields": [{"label": "password", "value": V}]}
    assert P.scan_args(args, "t").blocked


@pytest.mark.parametrize(
    "text",
    [
        '{"tax_id": "123456789", "tax_id": null}',
        '{"auth": "Sup3rS3cretPw", "auth": null}',
        '{"cfg": {"auth": "Sup3rS3cretPw", "auth": null}}',
        '{"tax_id": "123456789", "tax_id": "n/a"}',
        '{"auth": {"u": "Sup3rS3cretPw"}, "auth": null}',
        '{"tax_id": "123456789",}',
        '{"tax_id": 123456789,}',
        '{"auth": "Sup3rS3cretPw", "user": "bob"',
        "{'tax_id': '123456789'}",
        "{'auth': ('deploy', 'Sup3rS3cretPw')}",
    ],
)
def test_audit_json_labels_non_strict(text: str) -> None:
    logger = AuditLogger(MemorySink(), log_content=False)
    data = json.dumps(logger.log("prompt", text=text)["data"])
    assert "123456789" not in data and "Sup3rS3cretPw" not in data, data


def test_audit_json_label_in_dict_key() -> None:
    record = AuditLogger(MemorySink()).log(
        "tool_request", arguments={json.dumps({"tax_id": "123456789"}): 1}
    )
    assert "123456789" not in json.dumps(record)


@dataclass
class _Customer:
    name: str
    tax_id: str


@dataclass
class _Conn:
    host: str
    auth: tuple[str, str]


def test_audit_repr_labels() -> None:
    log = AuditLogger(MemorySink())
    for value in (
        str({"tax_id": "219099999"}),
        _Customer("Ann", "219099999"),
        _Conn("db", ("deploy", "Xq7-Tr0ub4dor-Zebra-91")),
    ):
        dumped = json.dumps(log.log("tool_result", result=value))
        assert "219099999" not in dumped and "Xq7-Tr0ub4dor-Zebra-91" not in dumped, dumped
    # Ordinary repr content stays readable.
    assert "Ann" in json.dumps(log.log("tool_result", result=_Customer("Ann", "219099999")))


@pytest.mark.parametrize(
    "text",
    [
        "grep password | head",
        "the password is set by the admin",
        "| Name | Type | Required |\n|---|---|---|\n| password | string | yes |",
        "| Field | Description |\n|---|---|\n| password | The user's login password |",
        "Password\n--------\nChoose a strong one.",
        "username,password\n",
        "a,b\n1,2",
        'replace("password", "token")',
        '<td>Password</td><td><input type="password"></td>',
        json.dumps(
            {"name": "DB_PASSWORD", "valueFrom": {"secretKeyRef": {"name": "s", "key": "pw"}}}
        ),
        json.dumps({"password": {"type": "string", "minLength": 12}}),
        "Key         Value\n---         -----\nusername    admin",
        "ENV DB_PASSWORD_FILE /run/secrets/db",
        "requirepass ${REDIS_PASSWORD}",
        "{'tax_id': None}",
    ],
)
def test_benign_inputs_unchanged(text: str) -> None:
    assert redact_text(text, raw=True)[0] == text


def test_new_rules_stay_linear() -> None:
    # 200k-character adversarial inputs for each new rule shape.
    inputs = [
        '"name": "password", ' * 10_000,
        '"value": "a", ' * 15_000,
        '"password": {' * 15_000,
        "<td>Password</td><td>" + " " * 200_000,
        "<name>password</name>" * 10_000,
        "- name: password\n  # c\n" * 8_000,
        "password  " * 20_000,
        'x("password", ' * 15_000,
        "| password |\n|---|\n" + "| a |\n" * 40_000,
        "password,a\n" + "b,c\n" * 50_000,
        '"auth": [' * 25_000,
        "smbclient -U " * 15_000,
        '{"value": "a", "b": 1, ' * 9_000,
        "- value: a\n  x: y\n" * 10_000,
        "'tax_id': " * 20_000,
        "(auth=(" * 30_000,
    ]
    for text in inputs:
        text = text[:200_000]
        with cpu_budget(_LINEAR, text[:40]):
            redact_text(text, max_scan_chars=len(text), raw=True)
        with cpu_budget(_LINEAR, text[:40]):
            AuditLogger(MemorySink()).log("prompt", text=text)


# Pre-merge review of r29: blank runs that the blank-separated rule, the HTML table rule and
# the Markdown delimiter row split quadratically.
@pytest.mark.parametrize(
    "shape",
    [
        lambda n: "password" + " " * n + "=x\n",
        lambda n: "password\t" + " \t" * (n // 2) + "=x\n",
        lambda n: "password" + "\t" * n + "x",
        lambda n: "<td>password" + " " * n + "x",
        lambda n: "a|b\n" + " " * n + "|x\n",
        lambda n: "a|b\n" + " \t" * (n // 2) + "|x\n",
    ],
)
def test_blank_runs_stay_linear(shape: Any) -> None:
    def cost(n: int) -> float:
        text = shape(n)
        start = time.thread_time()
        redact_text(text, max_scan_chars=len(text), raw=True)
        return time.thread_time() - start

    small, big = cost(50_000), cost(200_000)
    # 4x the input: linear is ~4x the time, quadratic ~16x.
    assert big < 8 * small + 0.3, (small, big)
    assert big < 4.5 * BUDGET_SCALE, big


@pytest.mark.parametrize(
    "text",
    [
        # CLI help listings and prose after two blanks
        "  --token       API token to use",
        "   password    The password to set on the account",
        "Password  must be at least 12 characters long.",
        "  -password    " + PW,
        # header-row tables under a word-list column
        "| Token | ID |\n|---|---|\n| hello | 1234 |",
        "token,count\nthe,523",
        "secret,count\nwhat,5",
        "sig,count\nabc,523",
        # auth and psk settings
        "auth: basic",
        "auth: ldap",
        "auth: required",
        "auth: authenticate",
        "auth = kerberos",
        json.dumps({"auth": "oauth2", "type": "bearer"}),
        "psk: none",
        "psk=disabled",
        # adjacent literals with blanks in the second
        "logger.info('token', 'refreshed ok now')",
        "_('Password', 'Mot de passe')",
    ],
)
def test_review_false_positives_unchanged(text: str) -> None:
    assert redact_text(text, raw=True)[0] == text


def test_cli_help_listing_not_read_as_blank_pair() -> None:
    # The older --flag rule still takes the first word; the blank-pair rule must not take the line.
    out = redact_text("  --password    Password for the admin user", raw=True)[0]
    assert "password_assignment" not in out and out.endswith(" for the admin user"), out


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        (f"password    {PW}   \n", PW),
        (f"password    {PW} # rotated", PW),
        (f'password    "a b {PW}"', PW),
        (f"db_password\t{PW}\r\nx\ty", PW),
        (f"ENV DB_PASSWORD  {PW} more", PW),
        (f"| user | Access Token |\n|---|---|\n| bob | {PW} |", PW),
        (f"id,client_secret\nx,{PW}", PW),
        (f"| user | password |\n   |---|---|   \n| bob | {PW} |", PW),
        ("auth: " + base64.b64encode(b"admin:admin").decode(), "YWRtaW46YWRtaW4="),
        ('psk="corpwifi2026"', "corpwifi2026"),
        ("psk=changeme", "changeme"),
        ('h.Set("Authorization", "Bearer abc.def.ghi123")', "abc.def.ghi123"),
        (f"_('Password', '{PW}')", PW),
    ],
)
def test_narrowed_rules_still_redact(text: str, secret: str) -> None:
    assert secret not in redact_text(text, raw=True)[0]
