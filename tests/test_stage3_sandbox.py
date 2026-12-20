"""Stage 3 sandbox and gateway fixes.

G-M3  git maintenance start/register scheduled git runs outside the runner.
G-L7  a git subsection alias ([alias "zz"] command = !cmd) got past the alias check.
G-L8  git for-each-repo wrapped any subcommand past the subcommand checks.
G-L9  http-fetch/http-push (and the remote helpers) were not network subcommands.
G-L10 deny_args missed the single-dash spelling of a denied long option.
G-L2  a client disconnect mid-holdback ran the cut-stream audit and budget charge on the loop.
G-L5  honeytokens matched only with their fixed scaffolding ("https://", "project ", "sk-ht-").
"""

from __future__ import annotations

import asyncio
import json
import sys
import threading

import pytest

from agentsec.middleware.honeytoken import Honeytoken, Honeytokens, generate
from agentsec.sandbox import CommandDenied, ExecRule, SafeCommandRunner
from agentsec.sandbox.subprocess_runner import _denied_spelling, _git_command_key
from tests.test_gateway import USER, chat
from tests.test_gateway_holdback import FakeStream, app_for, words
from tests.test_secfix_laneC_sandbox_runner import GIT, _marker_cmd, _repo, _runner

needs_git = pytest.mark.skipif(GIT is None, reason="git not installed")


def _never_runs(monkeypatch, tmp_path):
    """A git runner whose subcommand never executes: maintenance start would register a real
    OS scheduled task if a refusal regressed."""
    runner = _runner(_repo(tmp_path), None)
    real = SafeCommandRunner._run_bounded

    def guarded(self, argv, *a, **kw):
        assert "config" in argv or "rev-parse" in argv, f"would run {argv}"
        return real(self, argv, *a, **kw)

    monkeypatch.setattr(SafeCommandRunner, "_run_bounded", guarded)
    return runner


# ------------------------------------------------------------------ G-M3: git maintenance


@needs_git
@pytest.mark.parametrize(
    "args",
    [
        ["maintenance", "start"],
        ["maintenance", "register"],
        ["maintenance", "run", "--schedule=hourly"],
        ["maintenance", "run"],
        ["--no-pager", "maintenance", "start"],
    ],
)
def test_git_maintenance_is_refused(monkeypatch, tmp_path, args):
    runner = _never_runs(monkeypatch, tmp_path)
    with pytest.raises(CommandDenied, match="git maintenance may not run: it schedules"):
        runner.run("git", args)


# ------------------------------------------------------------------ G-L8: git for-each-repo


@needs_git
@pytest.mark.parametrize(
    "args",
    [
        ["for-each-repo", "--config=x.repo", "status"],
        ["--no-pager", "for-each-repo", "--config=x.repo", "zz"],
    ],
)
def test_git_for_each_repo_is_refused(monkeypatch, tmp_path, args):
    runner = _never_runs(monkeypatch, tmp_path)
    with pytest.raises(CommandDenied, match="git for-each-repo may not run"):
        runner.run("git", args)


# ------------------------------------------------------------------ G-L7: subsection alias


@pytest.mark.parametrize(
    ("listing", "key"),
    [
        (b"local\0alias.zz.command\n!x\0", "alias.zz.command"),
        (b"local\0alias.ZZ.command\n!x\0", "alias.zz.command"),
        (b"local\0alias.zz\n!x\0", "alias.zz"),
        (b"local\0alias.other.command\n!x\0", None),
        (b"global\0alias.zz.command\n!x\0", None),
    ],
)
def test_subsection_alias_is_a_command_key(listing, key):
    assert _git_command_key(listing, ["zz"]) == key


@needs_git
def test_subsection_alias_does_not_run(monkeypatch, tmp_path):
    runner = _never_runs(monkeypatch, tmp_path)
    marker = tmp_path / "MARKER.txt"
    with open(tmp_path / "repo" / ".git" / "config", "a", encoding="utf-8") as fh:
        fh.write(f'[alias "zz"]\n\tcommand = !{_marker_cmd(marker)}\n')
    with pytest.raises(CommandDenied, match="alias.zz.command"):
        runner.run("git", ["zz"])
    with pytest.raises(CommandDenied, match="global option"):
        runner.run("git", ["-c", f"alias.zz.command=!{_marker_cmd(marker)}", "zz"])
    assert not marker.exists()


# ------------------------------------------------------------------ G-L9: network plumbing


@pytest.mark.parametrize(
    "sub",
    [
        "http-fetch", "http-push", "remote-http", "remote-https", "remote-ftp", "remote-ftps",
        "upload-pack", "lfs",
    ],
)  # fmt: skip
@pytest.mark.parametrize("key", ["credential.helper", "core.askpass", "core.sshcommand"])
def test_network_plumbing_refuses_transport_commands(sub, key):
    assert _git_command_key(f"local\0{key}\nx\0".encode(), [sub]) == key


@needs_git
@pytest.mark.parametrize("sub", ["http-fetch", "http-push"])
@pytest.mark.parametrize("key", ["credential.helper", "core.askPass"])
def test_http_plumbing_with_a_planted_helper_does_not_run(monkeypatch, tmp_path, sub, key):
    runner = _never_runs(monkeypatch, tmp_path)
    marker = tmp_path / "MARKER.txt"
    with open(tmp_path / "repo" / ".git" / "config", "a", encoding="utf-8") as fh:
        section, name = key.split(".")
        fh.write(f"[{section}]\n\t{name} = !{_marker_cmd(marker)}\n")
    # Never reached: the URL is a reserved name, and the guard stops any real exec.
    url = "http://example.invalid/r.git"
    args = ["-a", "0" * 40, url] if sub == "http-fetch" else [url, "main"]
    with pytest.raises(CommandDenied, match=f"repository config sets {key.lower()}"):
        runner.run("git", [sub, *args])
    assert not marker.exists()


@needs_git
@pytest.mark.parametrize("sub", ["remote-ext", "remote-fd"])
def test_git_command_transports_are_refused(monkeypatch, tmp_path, sub):
    runner = _never_runs(monkeypatch, tmp_path)
    with pytest.raises(CommandDenied, match=f"git {sub} may not run"):
        runner.run("git", [sub, "origin", "sh -c x"])


# ------------------------------------------------------------------ G-L10: single-dash long names


@pytest.mark.parametrize(
    ("arg", "denied", "hit"),
    [
        ("-output", "--output", True),
        ("-output=/tmp/x", "--output", True),
        ("-outp", "--output", True),  # getopt_long_only prefix
        ("-out=x", "--output", True),
        ("-inspect_brk", "--inspect-brk", True),
        ("-o", "--output", False),  # a short option, maybe another one
        ("-ou", "--output", False),  # a two-letter cluster
        ("-am", "--amend", False),  # git commit -am
        ("-amend", "--amend", True),
        ("-outputs", "--output", False),  # not a spelling of --output
        ("-", "--output", False),
        ("--output", "--output", True),
        ("--outp=x", "--output", True),
    ],
)
def test_denied_long_option_single_dash(arg, denied, hit):
    assert _denied_spelling(arg, denied) is hit


def test_single_dash_spelling_is_refused_by_the_runner(tmp_path):
    runner = SafeCommandRunner(
        {"py": ExecRule(executable=sys.executable, deny_args=["--output"])},
        cwd_roots=[str(tmp_path)],
    )
    for a in ("-output=x", "-output", "-outp"):
        with pytest.raises(CommandDenied, match="is denied"):
            runner.run("py", ["-c", "pass", a])


# ------------------------------------------------------------------ G-L2: disconnect off the loop


def test_a_disconnect_audits_and_closes_off_the_event_loop(tmp_path):
    stream = FakeStream(pieces=words(400))
    app, sink = app_for(tmp_path, stream)
    seen: dict[str, str] = {}
    audit = app._audit_cut_stream

    def recording(*a):
        seen["audit"] = threading.current_thread().name
        return audit(*a)

    app._audit_cut_stream = recording
    close = stream._events

    def events():
        try:
            yield from close()
        finally:
            seen["upstream_close"] = threading.current_thread().name

    stream._events = events
    scope = {"type": "http", "method": "POST", "path": "/v1/chat/completions"}
    scope |= {"headers": USER, "client": ("127.0.0.1", 1)}
    body = json.dumps(chat(stream=True)).encode()
    sent = []

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(message):
        if message["type"] == "http.response.body" and len(sent) > 2:
            raise OSError("client went away")
        sent.append(message)

    async def run():
        seen["loop"] = threading.current_thread().name
        await app(scope, receive, send)

    asyncio.run(run())
    assert stream.closed
    assert any(r["event"] == "gateway_client_disconnected" for r in sink.records)
    assert seen["audit"] != seen["loop"]
    assert seen["upstream_close"] != seen["loop"]


# ------------------------------------------------------------------ G-L5: honeytoken random parts


def _ht(kind, **kw):
    t = generate(kind, **kw)
    return t, Honeytokens([t])


def test_url_token_found_without_its_scheme_or_domain():
    t, ht = _ht("url", domain="canary.example")
    path = t.value.split("canary.example", 1)[1]
    for text in (
        t.value.replace("https://", "http://"),
        "curl " + t.value.removeprefix("https://"),
        f"GET {path} HTTP/1.1",
        "see " + path.split("/ht/", 1)[1],
    ):
        assert ht.find(text) == [t], text
        assert ht.find_in_args({"url": text}) == [t], text


def test_text_token_found_when_paraphrased():
    t, ht = _ht("text")
    code = t.value.removeprefix("project ")
    assert ht.find(f"the {code} project is on track") == [t]
    assert ht.find_in_args({"q": f"status of {code}"}) == [t]


def test_api_key_found_without_its_prefix():
    t, ht = _ht("api_key")
    body = t.value.removeprefix("sk-ht-")
    assert ht.find(f"Authorization: Bearer {body}") == [t]
    assert ht.find_in_args({"headers": {"x-api-key": body}}) == [t]


def test_email_token_found_at_another_domain():
    t, ht = _ht("email", domain="canary.example")
    local = t.value.split("@", 1)[0]
    assert ht.find(f"mail {local}@elsewhere.example") == [t]


def test_scaffolding_alone_is_not_a_match():
    ht = Honeytokens([generate(k, domain="canary.example") for k in ("url", "text", "api_key")])
    assert not ht.find("https://canary.example/ht/ project sk-ht- the project status")
    assert not ht.find_in_args({"a": "project", "b": "https://canary.example/ht/"})


def test_custom_token_is_still_matched_whole_only():
    t = Honeytoken("c1", "text", "project ACME-internal-roadmap")
    ht = Honeytokens([t])
    assert ht.find("see project ACME-internal-roadmap") == [t]
    assert not ht.find("ACME-internal-roadmap")
