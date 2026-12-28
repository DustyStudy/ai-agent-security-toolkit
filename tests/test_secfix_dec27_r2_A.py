"""Dec 27 review, round 2, lane A: argument checks (cost, addresses in a path, hosts by place,
scp-form remotes, connection settings) and `off` in YAML."""

from __future__ import annotations

import functools
import json
import time

import pytest

from agentsec.sandbox import Policy, ToolGuard, argchecks
from agentsec.sandbox.policy import PolicyError, load_yaml_strict
from agentsec.types import ToolCall

PROFILES = ["strict", "balanced"]
INTERNAL = "metadata.google.internal"


@functools.cache
def _guard(profile: str, tool: str, arg: str) -> ToolGuard:
    policy = {"profile": profile, "tools": {tool: {"args": {arg: {"type": "any"}}}}}
    built = Policy.from_dict(policy)
    built.rate_limit = None
    return ToolGuard(built, dlp=None)


def _codes(tool: str, arg: str, value: object) -> list[str | None]:
    call = ToolCall(tool, {arg: value})
    return [_guard(p, tool, arg).evaluate(call).reason_code for p in PROFILES]


def _refused(tool: str, arg: str, value: object) -> bool:
    return _codes(tool, arg, value) == ["arg.ssrf"] * 2


def _passes(tool: str, arg: str, value: object) -> bool:
    return _codes(tool, arg, value) == [None] * 2


# ------------------------------------------------------------------ A1: escaped braces
@pytest.mark.parametrize("unit", ["{\\", "\\{", "{\\\\", "{u\\\\}", "{a}\\"])
def test_escaped_braces_cost_linear_time(unit):
    text = (unit * 199_000)[:199_000]
    start = time.process_time()
    argchecks.bare_host_reasons(text)
    assert time.process_time() - start < 2  # 50,000 characters: 15 s before


@pytest.mark.parametrize(
    "value",
    [
        # "{u\\}" is "u\": the pattern behind it is still one.
        "{u\\\\}{@foo.local,@foo.local}host:8080/x",
        "{foo.loc\\alhost,b}:8080/x",
    ],
)
def test_a_pattern_behind_a_backslash_from_a_pattern_is_expanded(value):
    assert _refused("scan", "url", value)


# ------------------------------------------------------------------ A2: numbers in a path
@pytest.mark.parametrize(
    "value",
    [
        "https://docs.example.com/10.4/install",
        "https://docs.rs/serde/0.9.1/serde/",
        "https://github.com/org/repo/releases/download/0.21.3/x.tar.gz",
        "https://stackoverflow.com/questions/12345678/how-to-x",
        "https://api.example.com/v1/operations/12345678:cancel",
        "https://unpkg.com/htmx.org@0.4.1/dist/htmx.js",
        "https://example.com/dist/foo-0.12.1/x.tar.gz",
        "https://example.com/release-10.4/notes",
        "node_modules/.pnpm/@types+node@10.17.60/node_modules/x.js",
        "node_modules/.pnpm/htmx.org@0.4.1/node_modules/x.js",
    ],
)
def test_a_version_or_number_in_a_path_is_no_address(value):
    assert _passes("fetch_url", "url", value)
    assert _passes("open_page", "page", value)


@pytest.mark.parametrize(
    "value",
    [
        "https://ok.example/r?u=http://127.1/",
        "https://ok.example/r?u=127.1:8080/x",
        "https://ok.example/r?u=127.1/x",
        "https://ok.example/r?u=//127.1/x",
        "https://ok.example/127.1:8080/x",
        "https://ok.example/10.0.0.5/x",
        "https://ok.example/http://127.1/x",
        "https://ok.example//127.1/x",
        "https://ok.example/redirect//127.1/x",
        "https://ok.example/redirect//2852039166/latest/meta-data/",
        "https://ok.example/redirect/%2F127.1/x",
        "https://ok.example/redirect/\\127.1/x",
        "https://ok.example/redirect//u@127.1/x",
        "http://127.1/x",
        "http://2130706433/x",
        "http:///127.1/x",
        # A number does not hide the URL behind it.
        "https://ok.example/3.4/r?u=http://10.0.0.5/",
        "https://ok.example/8.8.8.8/r?u=http://10.0.0.5/",
        "https://ok.example/r?v=3.4/&u=//10.0.0.5/",
        "8.8.8.8/r?u=http://10.0.0.5/",
    ],
)
def test_an_address_in_a_url_is_still_found(value):
    assert _refused("fetch_url", "page", value)


@pytest.mark.parametrize("value", ["git@127.1:org/x", "git@2130706433:org/x"])
def test_a_short_address_behind_a_user_is_still_found(value):
    assert _refused("clone", "repository", value)
    assert _refused("curl", "target", "u:p@127.1/x")
    assert _codes("note", "title", "see 127.1:8080/admin")[0] == "arg.ssrf"


@pytest.mark.parametrize(
    "text",
    [
        "curl -o /tmp/x u:p@127.1/latest",
        "/usr/bin/curl u:p@2130706433/latest",
        "/usr/bin/curl root@127.1/latest",
        "See https://docs.example.com/a and open u:p@127.1/admin",
        "https://ok.example/r?u=user@127.1/x",
    ],
)
def test_a_slash_in_another_word_makes_no_package_of_a_user(text):
    assert _codes("run", "command", text)[0] == "arg.ssrf"


@pytest.mark.parametrize(
    "unit", ["a@1.2/", "1.2/", "/a@1.2/", "@1.2/", "x//1.2/", "1.2.3.4/", "/1.2:", "1."]
)
def test_addresses_cost_linear_time(unit):
    text = (unit * 199_000)[:199_000]
    start = time.process_time()
    argchecks.ssrf_reasons(text)
    assert time.process_time() - start < 2


# ------------------------------------------------------------------ A3, A4: hosts by place
@pytest.mark.parametrize(
    ("tool", "arg", "value"),
    [
        ("check_all", "hosts", {"primary": INTERNAL}),
        ("check_all", "hosts", {"loc": INTERNAL + "/x"}),
        ("check_all", "hosts", {"primary": [INTERNAL]}),
        ("check_all", "hosts", [{"primary": "foo.localhost:8080/x"}]),
        ("check_all", "hosts", json.dumps({"primary": INTERNAL})),
        ("check_all", "config", {"hosts": {"primary": INTERNAL}}),
        ("check_all", "config", json.dumps({"hosts": {"primary": INTERNAL}})),
        # Not a record: no list around it, or no key that only a record has.
        ("check_all", "hosts", {"name": "a.example", "primary": INTERNAL}),
        ("check_all", "hosts", [{"db-server": "a.example", "primary": INTERNAL}]),
        ("check_all", "hosts", [{"name": INTERNAL, "port": 80}]),
        ("check_all", "hosts", [{"id": 1, "host": INTERNAL}]),
        ("curl", "links", {"a": INTERNAL + "/x"}),
        ("health_check", "host", 2130706433),
        ("health_check", "host", 127.1),
        ("health_check", "hosts", [2130706433]),
        ("health_check", "config", {"host": 2130706433}),
    ],
)
def test_a_host_in_a_mapping_or_as_a_number_is_judged(tool, arg, value):
    assert _refused(tool, arg, value)


@pytest.mark.parametrize(
    ("tool", "arg", "value"),
    [
        ("connect", "server", {"name": "kubernetes", "version": "10.4", "user": "a@corp.local"}),
        ("connect", "server", {"path": "/x.local", "description": "runs db.local"}),
        ("connect", "servers", {"primary": {"region": "eu.local"}}),
        ("connect", "hosts", {"primary": "a.example.com", "weight": 10.5}),
        ("add", "server", {"command": "node", "args": ["--env-file", ".env.local"]}),
        ("add", "servers", [{"command": "node", "envFile": ".env.local"}]),
        ("add", "server", {"config": "settings.local", "cluster_domain": "cluster.local"}),
        ("add", "servers", [{"name": "web", "config": "settings.local"}]),
        ("add", "servers", json.dumps([{"name": "web", "config": "settings.local"}])),
        ("add", "servers", [json.dumps({"id": 1, "config": "settings.local"})]),
        ("add", "mcp", {"servers": [{"command": "node", "args": ["--config", "config.local"]}]}),
        ("add", "endpoints", [{"path": "/x", "handler": "api.internal:get_x"}]),
        ("add", "addresses", [{"name": "Bob", "domain": "corp.local"}]),
        ("add", "webhooks", [{"url": "https://a.example/h", "template": "{{a}} {{b}}" * 9}]),
        ("add", "webhooks", [{"url": "https://a.example/h", "template": "a," * 5000}]),
        ("add", "webhook", {"url": "https://a.example/h", "template": "a," * 5000}),
        ("add", "address", {"street": "1 Main St", "area": "hq.local"}),
        ("connect", "servers", 3),
        ("connect", "host", True),
        ("curl", "max_time", 2130706433),
        ("connect", "port", 5432),
        ("send", "data", {"primary": INTERNAL}),
    ],
)
def test_settings_and_numbers_that_are_no_hosts_pass(tool, arg, value):
    assert _passes(tool, arg, value)


@pytest.mark.parametrize(
    ("arg", "kind", "value"), [("address", "integer", 0xE000ED00), ("hosts", "number", 0.5)]
)
def test_a_number_declared_as_one_is_no_host(arg, kind, value):
    policy = {"profile": "strict", "tools": {"read": {"args": {arg: {"type": kind}}}}}
    decision = ToolGuard(Policy.from_dict(policy), dlp=None).evaluate(
        ToolCall("read", {arg: value})
    )
    assert decision.reason_code is None


# ------------------------------------------------------------------ A5: scp-form remotes
@pytest.mark.parametrize("arg", ["repository", "remote", "url"])
@pytest.mark.parametrize(
    "value",
    [
        f"git@{INTERNAL}:org/x",
        f"git@{INTERNAL}:org/my repo",
        f"git@{INTERNAL}:123/x",
        f"git@{INTERNAL}: org/x",
        f"{INTERNAL}:org/x",
        "git@10.0.0.5: org/x",
        "10.0.0.5:org/x",
    ],
)
def test_the_host_of_an_scp_form_remote_is_judged(arg, value):
    assert _refused("clone", arg, value)
    assert _refused("clone", "options", {arg: value})


@pytest.mark.parametrize("arg", ["repos", "repositories", "remotes"])
def test_the_remotes_of_a_list_are_judged(arg):
    assert _refused("mirror", arg, [f"git@{INTERNAL}:org/x"])
    assert _refused("mirror", "config", {arg: [f"{INTERNAL}:org/x"]})
    assert _passes("mirror", arg, ["git@github.com:org/x", "kubernetes/website"])


@pytest.mark.parametrize("arg", ["repos", "repositories", "remotes"])
def test_the_remotes_of_a_mapping_are_judged(arg):
    assert _refused("mirror", arg, {"upstream": f"git@{INTERNAL}:org/x"})
    assert _refused("mirror", arg, {"app": ["git@10.0.0.5: org/x"]})
    assert _refused("mirror", "config", json.dumps({arg: {"app": f"{INTERNAL}:org/x"}}))
    assert _refused("mirror", arg, [{"upstream": f"git@{INTERNAL}:org/x"}])
    public = {"app": "kubernetes/website", "x": "git@github.com:org/x", "y": "10.4"}
    assert _passes("mirror", arg, public)
    assert _passes("mirror", arg, [{"name": "x", "entry": "app.internal:main"}])
    assert _passes("mirror", arg, {"app": {"entry": "app.internal:main"}})


def test_a_remote_with_a_user_is_judged_under_any_target_name():
    assert _refused("clone", "src", f"git@{INTERNAL}:org/x")
    assert _refused("clone", "target", "git@10.0.0.5:org/x")


@pytest.mark.parametrize("arg", ["targets", "destinations", "sites", "locations", "proxies"])
def test_a_plural_target_name_is_a_target_name(arg):
    assert _refused("deploy", arg, f"deploy@{INTERNAL}:/srv/app")
    assert _refused("deploy", arg, [f"deploy@{INTERNAL}:/srv/app"])
    assert _refused("deploy", "options", {arg: {"web": f"deploy@{INTERNAL}:/srv/app"}})
    assert _passes("deploy", arg, ["app.internal:create_app", "d@web.example.com:/srv", "10.4"])
    assert _passes("deploy", "options", {arg: ["eu-west-1", "src/app.py"], "note": "see x"})


@pytest.mark.parametrize("arg", ["sites", "pages", "locations"])
def test_a_fetch_tool_reads_a_plural_source_as_hosts(arg):
    assert _refused("crawl", arg, [f"{INTERNAL}/x"])
    assert _passes("crawl", arg, ["a.example.com/x", "1-5", "10.4"])


@pytest.mark.parametrize(
    ("arg", "value"),
    [
        ("repository", "git@github.com:org/x"),
        ("repository", "github.com:org/x"),
        ("target", "C:\\work\\x.local"),
        ("target", "note: see x.local"),
        ("target", "app.internal:create_app"),
        ("target", "com.example.internal:core:1.0"),
        ("src", "config.local:ro"),
        ("dest", "env.local:/app/.env"),
        ("role", "alice@corp.local:admin"),
        ("title", "ops@corp.local:hello"),
    ],
)
def test_public_remotes_and_text_with_a_colon_pass(arg, value):
    assert _passes("clone", arg, value)


def test_a_sentence_with_an_address_and_a_colon_passes_in_balanced():
    assert _codes("note", "title", "me@10.0.0.5: hello")[1] is None
    assert _codes("run", "target", "npm@10.2: upgrade")[1] is None
    assert _codes("run", "target", "utils.py:calls http://localhost:3000")[1] is None


# ------------------------------------------------------------------ A6: connection settings
@pytest.mark.parametrize(
    ("arg", "value"),
    [
        ("config", {"host": "db.example.com", "port": 5432, "database": "crm"}),
        ("config", json.dumps({"host": "db.example.com", "user": "u"})),
        ("services", [{"name": "web", "host": "web.example.com"}]),
        ("config", {"connection": "mysql", "host": "db.example.com"}),
    ],
)
def test_the_host_of_a_connection_setting_is_no_header(arg, value):
    assert _passes("db_connect", arg, value)


@pytest.mark.parametrize(
    ("arg", "value"),
    [
        ("config", {"host": "10.0.0.5", "port": 5432}),
        ("config", {"host": "localhost"}),
        ("headers", {"host": "admin.corp"}),
        ("extraHeaders", json.dumps({"host": "admin.corp"})),
        ("options", {"headers": {"host": "admin.corp"}}),
        ("httpheaders", {"host": "admin.corp"}),
        ("options", {"HTTPheaders": {"host": "admin.corp"}}),
        ("options", {"host": "admin.corp", "referer": "x"}),
        ("options", {"host": "admin.corp", "Origin": "x"}),
        ("options", {"headers": [{"host": "admin.corp"}]}),
        ("options", {"Host": "admin.corp"}),
        ("options", {"host": "admin.corp", "User-Agent": "x"}),
        ("options", {"host": "admin.corp", "authorization": "x"}),
        ("options", {"x-forwarded-host": "admin.corp"}),
        ("options", [["host", "admin.corp"]]),
        ("options", {"name": "host", "value": "admin.corp"}),
    ],
)
def test_host_headers_and_internal_settings_are_refused(arg, value):
    assert _refused("http_request", arg, value)


# ------------------------------------------------------------------ A7: `off` in YAML
def test_a_bare_off_in_yaml_turns_a_check_off():
    text = "arg_checks: {sql: off, ssrf: deny}\ntools: {query: {arg_checks: {sql: off}}}\n"
    policy = Policy.from_dict(load_yaml_strict(text))
    assert policy.arg_checks == {"sql": "off", "ssrf": "deny"}
    assert policy.tools["query"].arg_checks == {"sql": "off"}


@pytest.mark.parametrize("value", [True, None, 0, "no"])
def test_other_values_of_a_check_stay_errors(value):
    with pytest.raises(PolicyError):
        Policy.from_dict({"arg_checks": {"sql": value}})
