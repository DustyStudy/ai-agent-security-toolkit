"""Signed policy bundles: per-group policy, tamper and rollback refusal, hot reload."""

from __future__ import annotations

import json
import textwrap
from datetime import UTC, datetime, timedelta

import pytest

pytest.importorskip("cryptography")
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from agentsec.gateway import ConfigError, Gateway, load_config  # noqa: E402
from agentsec.gateway.bundle import (  # noqa: E402
    BundleError,
    load_bundle,
    sign_bundle,
    write_state,
)
from agentsec.gateway.policyset import PolicySet  # noqa: E402
from agentsec.middleware.audit import MemorySink  # noqa: E402
from tests.test_gateway import FakeUpstream, call, chat, tool  # noqa: E402

KEY = Ed25519PrivateKey.generate()
OTHER = Ed25519PrivateKey.generate()


def pem(key):
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def pub_pem(key):
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


ENG_POLICY = "version: 1\ntools:\n  search:\n    args:\n      q: {type: string}\n"
FIN_POLICY = "version: 1\ntools:\n  ledger: {}\n"


def manifest(revision=1, expires=None, extra_entries=""):
    expires = expires or (datetime.now(UTC) + timedelta(days=30)).isoformat()
    return textwrap.dedent(
        f"""\
        revision: {revision}
        expires: '{expires}'
        group_policies:
          - group: eng
            tools: policies/eng.yaml
            models: [local, big]
          - group: finance
            tools: policies/fin.yaml
            models: [local]
            output: {{protected: [FIN-CANARY]}}
        """
    ) + textwrap.dedent(extra_entries)


def make_bundle(root, revision=1, key=KEY, **kw):
    (root / "policies").mkdir(parents=True, exist_ok=True)
    (root / "policies" / "eng.yaml").write_text(ENG_POLICY)
    (root / "policies" / "fin.yaml").write_text(FIN_POLICY)
    (root / "manifest.yaml").write_text(manifest(revision, **kw))
    sign_bundle(root, pem(key))
    return root


def pub(tmp_path):
    path = tmp_path / "bundle.pub"
    path.write_bytes(pub_pem(KEY))
    return path


def load(root):
    from agentsec.gateway.bundle import load_public_key

    return load_bundle(root, load_public_key(pub_pem(KEY)), upstreams={"local", "big"})


# --------------------------------------------------------------------- verification


def test_a_signed_bundle_loads_and_resolves_groups(tmp_path):
    policies = load(make_bundle(tmp_path / "b"))
    assert policies.revision.startswith("bundle:1:")
    assert policies.resolve(["eng"]).group == "eng"
    assert policies.resolve(["finance", "eng"]).group == "eng"  # first match wins
    assert policies.resolve(["sales"]) is None  # no match and no "*": 403


@pytest.mark.parametrize(
    "tamper",
    [
        lambda b: (b / "policies" / "eng.yaml").write_text(ENG_POLICY + "  delete_repo: {}\n"),
        lambda b: (b / "manifest.yaml").write_text(manifest(99)),
        lambda b: (b / "manifest.sig").unlink(),
        lambda b: (b / "manifest.sig").write_text("{not json"),
        lambda b: sign_bundle(b, pem(OTHER)),
        lambda b: (b / "manifest.sig").write_text(
            json.dumps({**json.loads((b / "manifest.sig").read_text()), "files": {}})
        ),
    ],
    ids=["policy-edited", "manifest-edited", "no-sig", "bad-sig", "other-key", "files-dropped"],
)
def test_tampered_bundles_are_refused(tmp_path, tamper):
    root = make_bundle(tmp_path / "b")
    tamper(root)
    with pytest.raises(BundleError):
        load(root)


def test_expired_bundles_are_refused(tmp_path):
    past = (datetime.now(UTC) - timedelta(minutes=1)).isoformat()
    with pytest.raises(BundleError, match="expired"):
        load(make_bundle(tmp_path / "b", expires=past))


@pytest.mark.parametrize("bad", ["../outside.yaml", "/etc/passwd", "policies\\eng.yaml"])
def test_bundle_paths_must_stay_inside_the_bundle(tmp_path, bad):
    root = make_bundle(tmp_path / "b")
    (tmp_path / "outside.yaml").write_text(ENG_POLICY)
    (root / "manifest.yaml").write_text(manifest().replace("policies/eng.yaml", bad))
    with pytest.raises(BundleError, match="inside the bundle|escapes"):
        sign_bundle(root, pem(KEY))


def test_unknown_models_and_keys_are_refused(tmp_path):
    root = make_bundle(tmp_path / "b")
    (root / "manifest.yaml").write_text(manifest().replace("[local, big]", "[local, gpt-x]"))
    sign_bundle(root, pem(KEY))
    with pytest.raises(BundleError, match="unknown upstreams"):
        load(root)
    (root / "manifest.yaml").write_text(manifest() + "surprise: 1\n")
    sign_bundle(root, pem(KEY))
    with pytest.raises(BundleError, match="unknown manifest keys"):
        load(root)


@pytest.mark.parametrize(
    "extra",
    [
        "  - group: eng\n    tools: policies/fin.yaml\n    models: [local]\n",
        "  - group: '*'\n    tools: policies/eng.yaml\n    models: [local]\n"
        "  - group: sales\n    tools: policies/fin.yaml\n    models: [local]\n",
    ],
    ids=["repeated-group", "entry-after-star"],
)
def test_an_entry_no_user_can_reach_is_refused(tmp_path, extra):
    # First match wins, so a repeated group or anything after "*" would silently drop a policy.
    root = make_bundle(tmp_path / "b")
    (root / "manifest.yaml").write_text(manifest() + extra)  # dedent would drop the indent
    sign_bundle(root, pem(KEY))
    with pytest.raises(BundleError, match="never used"):
        load(root)


# ---------------------------------------------------------------------- the gateway


def write_config(tmp_path, root, extra=""):
    (tmp_path / "gateway.yaml").write_text(
        "identity: {mode: header}\n"
        f"bundle: {{dir: '{root.as_posix()}', public_key_file: bundle.pub{extra}}}\n"
        "upstreams:\n"
        "  local: {url: 'http://127.0.0.1:11434/v1', model: m}\n"
        "  big: {url: 'http://127.0.0.1:11435/v1', model: m2}\n"
        "audit: {file: audit.jsonl}\n"
    )
    pub(tmp_path)
    return load_config(tmp_path / "gateway.yaml")


def who(groups):
    return [(b"x-auth-request-user", b"alice"), (b"x-auth-request-groups", groups.encode())]


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def gateway(tmp_path, root, upstream=None, extra=""):
    sink, clock = MemorySink(), Clock()
    app = Gateway(
        write_config(tmp_path, root, extra),
        transport=upstream or FakeUpstream(),
        sink=sink,
        clock=clock,
        allow_unprotected_header_identity=True,
    )
    return app, sink, clock


def test_each_group_gets_its_own_tools_models_and_output_rules(tmp_path):
    upstream = FakeUpstream({"role": "assistant", "content": "the FIN-CANARY value"})
    app, sink, _ = gateway(tmp_path, make_bundle(tmp_path / "b"), upstream)
    body = chat(tools=[tool("search"), tool("ledger")])
    assert call(app, body=body, headers=who("eng"))[0] == 200
    assert [t["function"]["name"] for t in upstream.requests[-1]["tools"]] == ["search"]
    status, out = call(app, body=body, headers=who("finance"))
    assert [t["function"]["name"] for t in upstream.requests[-1]["tools"]] == ["ledger"]
    assert "FIN-CANARY" not in json.dumps(out)  # finance's protected string
    big = {**chat(), "model": "big"}
    assert call(app, body=big, headers=who("eng"))[0] == 200
    assert call(app, body=big, headers=who("finance"))[0] == 404  # not in finance's models
    models = call(app, "/v1/models", method="GET", headers=who("finance"))[1]
    assert [m["id"] for m in models["data"]] == ["local"]
    assert call(app, body=chat(), headers=who("sales"))[0] == 403
    req = [r for r in sink.records if r["event"] == "gateway_request"][-1]
    assert req["data"]["policy_group"] == "eng" and req["data"]["policy_rev"].startswith(
        "bundle:1:"
    )


def rev_of_last_request(sink):
    return [r for r in sink.records if r["event"] == "gateway_request"][-1]["data"]["policy_rev"]


def test_a_newer_signed_bundle_is_picked_up_without_a_restart(tmp_path):
    root = make_bundle(tmp_path / "b")
    app, sink, clock = gateway(tmp_path, root)
    call(app, body=chat(), headers=who("eng"))
    assert rev_of_last_request(sink).startswith("bundle:1:")
    make_bundle(root, revision=2)
    call(app, body=chat(), headers=who("eng"))  # not due yet
    assert rev_of_last_request(sink).startswith("bundle:1:")
    clock.t = 11
    call(app, body=chat(), headers=who("eng"))
    assert rev_of_last_request(sink).startswith("bundle:2:")
    assert "gateway_bundle_loaded" in [r["event"] for r in sink.records]


@pytest.mark.parametrize("change", ["rollback", "tampered", "other-key"])
def test_bad_reloads_keep_the_last_good_bundle_and_are_audited_once(tmp_path, change):
    root = make_bundle(tmp_path / "b", revision=5)
    app, sink, clock = gateway(tmp_path, root)
    if change == "rollback":
        make_bundle(root, revision=4)  # validly signed, but older
    elif change == "tampered":
        (root / "policies" / "eng.yaml").write_text(ENG_POLICY + "  delete_repo: {}\n")
        (root / "manifest.yaml").write_text(manifest(6))  # changed, so the reload is attempted
    else:
        make_bundle(root, revision=6, key=OTHER)
    for t in (11, 22, 33):
        clock.t = t
        assert call(app, body=chat(), headers=who("eng"))[0] == 200
        assert rev_of_last_request(sink).startswith("bundle:5:")
    rejected = [r for r in sink.records if r["event"] == "gateway_bundle_rejected"]
    assert len(rejected) == 1


def test_an_expired_bundle_stops_service(tmp_path):
    app, _, _ = gateway(tmp_path, make_bundle(tmp_path / "b"))
    current = app._policies
    app._policies = PolicySet(
        current.revision, current.groups, datetime.now(UTC) - timedelta(seconds=1), 1
    )
    status, body = call(app, body=chat(), headers=who("eng"))
    assert status == 503 and body["error"]["code"] == "policy_expired"


@pytest.mark.parametrize("expired", [False, True], ids=["no-matching-group", "expired-bundle"])
def test_policy_refusals_before_the_limiter_are_budgeted_per_user(tmp_path, expired):
    # These run before the per-user limiter: a flood must not write one record per request.
    from agentsec.gateway import app as gw

    app, sink, clock = gateway(tmp_path, make_bundle(tmp_path / "b"))
    if expired:
        p = app._policies
        app._policies = PolicySet(p.revision, p.groups, datetime.now(UTC) - timedelta(1), 1)
    flood = gw.PREAUTH_AUDIT_BURST + 50
    statuses = {
        call(app, "/v1/models", method="GET", headers=who("sales"))[0] for _ in range(flood)
    }
    assert statuses == {503 if expired else 403}
    rejected = [r for r in sink.records if r["event"] == "gateway_rejected"]
    assert len(rejected) == gw.PREAUTH_AUDIT_BURST and rejected[0]["actor"] == "alice"
    clock.t += 60 / gw.PREAUTH_AUDIT_PER_MIN  # one token back
    call(app, "/v1/models", method="GET", headers=who("sales"))
    rejected = [r for r in sink.records if r["event"] == "gateway_rejected"]
    assert len(rejected) == gw.PREAUTH_AUDIT_BURST + 1


@pytest.mark.parametrize(
    ("extra", "top", "match"),
    [
        ("", "policy: p.yaml\n", "put policy"),
        (", min_revision: 7", "", "min_revision"),
    ],
)
def test_unsafe_bundle_config_is_refused(tmp_path, extra, top, match):
    root = make_bundle(tmp_path / "b")
    (tmp_path / "gateway.yaml").write_text(
        "identity: {mode: header}\n"
        + top
        + f"bundle: {{dir: '{root.as_posix()}', public_key_file: bundle.pub{extra}}}\n"
        "upstreams: {local: {url: 'http://127.0.0.1:1/v1'}, big: {url: 'http://127.0.0.1:2/v1'}}\n"
        "audit: {file: a.jsonl}\n"
    )
    pub(tmp_path)
    with pytest.raises(ConfigError, match=match):
        load_config(tmp_path / "gateway.yaml")


def test_the_gateway_will_not_start_on_a_bad_bundle(tmp_path):
    root = make_bundle(tmp_path / "b")
    (root / "policies" / "fin.yaml").write_text("version: 1\ntools: {}\n")
    with pytest.raises(ConfigError, match="signed hash"):
        write_config(tmp_path, root)


def test_cli_signs_and_verifies(tmp_path, monkeypatch, capsys):
    from agentsec.cli import main

    root = make_bundle(tmp_path / "b")
    (root / "manifest.sig").unlink()
    monkeypatch.setenv("AGENTSEC_TEST_BUNDLE_KEY", pem(KEY).decode())
    assert main(["bundle", "sign", str(root), "--key", "env:AGENTSEC_TEST_BUNDLE_KEY"]) == 0
    assert main(["bundle", "verify", str(root), "--public-key", str(pub(tmp_path))]) == 0
    assert "bundle ok: bundle:1:" in capsys.readouterr().out
    (root / "policies" / "eng.yaml").write_text("version: 1\n")
    assert main(["bundle", "verify", str(root), "--public-key", str(pub(tmp_path))]) == 1


def test_the_example_bundle_signs_and_loads(tmp_path):
    import shutil
    from pathlib import Path

    root = tmp_path / "bundle"
    shutil.copytree(Path(__file__).parents[1] / "examples" / "bundle", root)
    sign_bundle(root, pem(KEY))
    from agentsec.gateway.bundle import load_public_key

    policies = load_bundle(
        root,
        load_public_key(pub_pem(KEY)),
        upstreams={"llama3.1-8b"},
        now=datetime(2026, 11, 15, tzinfo=UTC),
    )
    assert [g.group for g in policies.groups] == ["ml-platform", "*"]


# ------------------------------------------------------------ review findings


def test_a_bundle_published_before_the_gateway_starts_is_still_picked_up(tmp_path):
    """The first fingerprint described the files on disk, not the bundle loaded at config time."""
    root = make_bundle(tmp_path / "b")
    config = write_config(tmp_path, root)  # loads revision 1
    make_bundle(root, revision=2)  # published before the Gateway is built
    sink, clock = MemorySink(), Clock()
    app = Gateway(
        config,
        transport=FakeUpstream(),
        sink=sink,
        clock=clock,
        allow_unprotected_header_identity=True,
    )
    clock.t = 11
    call(app, body=chat(), headers=who("eng"))
    assert rev_of_last_request(sink).startswith("bundle:2:")


def test_a_huge_signature_file_is_not_read_into_memory(tmp_path, monkeypatch):
    import agentsec.gateway.app.core as app_mod

    root = make_bundle(tmp_path / "b")
    app, sink, clock = gateway(tmp_path, root)
    monkeypatch.setattr(app_mod, "MAX_FILE_BYTES", 100)
    (root / "manifest.sig").write_bytes(b"x" * 10_000)
    reads = []
    real_open = type(root).open

    def tracking_open(self, *a, **kw):
        fh = real_open(self, *a, **kw)
        real_read = fh.read

        def read(n=-1):
            reads.append(n)
            return real_read(n)

        fh.read = read
        return fh

    monkeypatch.setattr(type(root), "open", tracking_open)
    app._bundle_fingerprint()
    assert reads and all(0 < n <= 101 for n in reads)


def test_a_malformed_but_signed_manifest_is_a_logged_rejection(tmp_path):
    root = make_bundle(tmp_path / "b")
    app, sink, clock = gateway(tmp_path, root)
    (root / "manifest.yaml").write_text(
        manifest(2).replace("group: eng", "group: eng\n    mode: []")
    )
    sign_bundle(root, pem(KEY))
    clock.t = 11
    assert call(app, body=chat(), headers=who("eng"))[0] == 200
    assert [r for r in sink.records if r["event"] == "gateway_bundle_rejected"]


def test_the_state_file_refuses_rollback_across_restarts(tmp_path):
    root = make_bundle(tmp_path / "b", revision=10)
    extra = ", state_file: state.json"
    # Accepts 10; `serve` records it (load_config alone only checks the state file).
    write_state(tmp_path / "state.json", write_config(tmp_path, root, extra).policies)
    assert json.loads((tmp_path / "state.json").read_text())["revision"] == 10
    make_bundle(root, revision=5)  # older but validly signed and unexpired
    with pytest.raises(ConfigError, match="rollback refused"):
        write_config(tmp_path, root, extra)
    make_bundle(root, revision=10)  # same number, different bundle (a new expiry)
    (root / "manifest.yaml").write_text(manifest(10).replace("FIN-CANARY", "OTHER"))
    sign_bundle(root, pem(KEY))
    with pytest.raises(ConfigError, match="rollback refused"):
        write_config(tmp_path, root, extra)
    make_bundle(root, revision=11)
    assert write_config(tmp_path, root, extra).policies.numeric_revision == 11


def resign_eng_only(root, policy="version: 1\ntools: {}\n"):
    """The same manifest.yaml re-signed after editing only a policy file."""
    (root / "policies" / "eng.yaml").write_text(policy)
    sign_bundle(root, pem(KEY))


def test_policy_rev_covers_every_signed_file_not_just_the_manifest(tmp_path):
    root = make_bundle(tmp_path / "b", revision=5)
    before = load(root).revision
    resign_eng_only(root)
    assert load(root).revision.startswith("bundle:5:") and load(root).revision != before


def test_the_state_file_refuses_old_policy_files_at_the_same_revision(tmp_path):
    root = make_bundle(tmp_path / "b", revision=5)
    extra = ", state_file: state.json"
    old = {p: (root / p).read_bytes() for p in ("policies/eng.yaml", "manifest.sig")}
    resign_eng_only(root)  # tightened, same revision number
    write_state(tmp_path / "state.json", write_config(tmp_path, root, extra).policies)
    for p, data in old.items():  # a bundle-directory writer puts the old signed files back
        (root / p).write_bytes(data)
    with pytest.raises(ConfigError, match="rollback refused"):
        write_config(tmp_path, root, extra)


def test_a_state_file_from_before_policy_rev_covered_files_still_starts(tmp_path):
    """Older versions recorded bundle:<n>:<manifest hash>; the same bundle must still start."""
    import hashlib

    root = make_bundle(tmp_path / "b", revision=5)
    legacy = f"bundle:5:{hashlib.sha256((root / 'manifest.yaml').read_bytes()).hexdigest()[:16]}"
    state = tmp_path / "state.json"
    state.write_text(json.dumps({"revision": 5, "policy_rev": legacy}))
    extra = ", state_file: state.json"
    assert write_config(tmp_path, root, extra).policies.numeric_revision == 5
    (root / "manifest.yaml").write_text(manifest(5).replace("FIN-CANARY", "OTHER"))
    sign_bundle(root, pem(KEY))
    with pytest.raises(ConfigError, match="rollback refused"):
        write_config(tmp_path, root, extra)


def test_a_reload_at_the_same_revision_with_other_policy_files_is_audited(tmp_path):
    root = make_bundle(tmp_path / "b", revision=5)
    app, sink, clock = gateway(tmp_path, root)
    call(app, body=chat(), headers=who("eng"))
    before = rev_of_last_request(sink)
    resign_eng_only(root)
    clock.t = 11
    call(app, body=chat(), headers=who("eng"))
    assert rev_of_last_request(sink) == before  # the last good bundle stays in force
    rejected = [r for r in sink.records if r["event"] == "gateway_bundle_rejected"]
    assert len(rejected) == 1 and "rollback refused" in rejected[0]["data"]["reason"]


def test_reloads_record_the_state_before_enforcing(tmp_path):
    root = make_bundle(tmp_path / "b")
    app, sink, clock = gateway(tmp_path, root, extra=", state_file: state.json")
    make_bundle(root, revision=2)
    clock.t = 11
    call(app, body=chat(), headers=who("eng"))
    assert json.loads((tmp_path / "state.json").read_text())["revision"] == 2


# ------------------------------------------------------------------- MCP in bundles


def mcp_bundle(root, pins='{"version": 1, "tools": {"docs__search": "abc"}}', mcp="[docs]"):
    (root / "pins").mkdir(parents=True, exist_ok=True)
    (root / "pins" / "docs.json").write_text(pins)
    make_bundle(
        root,
        extra_entries="""\
        mcp_pins: {docs: pins/docs.json}
        """,
    )
    text = (
        (root / "manifest.yaml")
        .read_text()
        .replace("    models: [local, big]\n", f"    models: [local, big]\n    mcp: {mcp}\n")
    )
    (root / "manifest.yaml").write_text(text)
    sign_bundle(root, pem(KEY))
    return root


def load_mcp(root, mcp_upstreams=frozenset({"docs"})):
    from agentsec.gateway.bundle import load_public_key

    return load_bundle(
        root,
        load_public_key(pub_pem(KEY)),
        upstreams={"local", "big"},
        mcp_upstreams=set(mcp_upstreams),
    )


def test_a_bundle_carries_mcp_access_and_signed_pins(tmp_path):
    policies = load_mcp(mcp_bundle(tmp_path / "b"))
    eng, fin = policies.groups
    assert eng.mcp == frozenset({"docs"}) and fin.mcp == frozenset()
    assert policies.mcp_pins == {"docs": {"docs__search": "abc"}}


def test_a_tampered_pin_file_fails_the_signature(tmp_path):
    root = mcp_bundle(tmp_path / "b")
    (root / "pins" / "docs.json").write_text('{"version": 1, "tools": {}}')
    with pytest.raises(BundleError, match="signed hash"):
        load_mcp(root)


@pytest.mark.parametrize(
    ("kw", "upstreams", "error"),
    [
        ({"mcp": "[nope]"}, {"docs"}, "unknown mcp_upstreams"),
        ({}, set(), "unknown mcp_upstream"),
        ({"pins": "[]"}, {"docs"}, "pin file"),
        ({"pins": "not json"}, {"docs"}, "not JSON"),
    ],
)
def test_mcp_bundle_settings_are_validated(tmp_path, kw, upstreams, error):
    with pytest.raises(BundleError, match=error):
        load_mcp(mcp_bundle(tmp_path / "b", **kw), mcp_upstreams=upstreams)


def bundle_with_group(root, entry):
    make_bundle(root)
    with (root / "manifest.yaml").open("a") as f:  # group_policies is the last key
        f.write(entry)
    sign_bundle(root, pem(KEY))
    return root


def test_each_bundle_group_carries_its_own_dlp_policy(tmp_path):
    entry = (
        "  - group: support\n"
        "    tools: policies/eng.yaml\n"
        "    dlp: {categories: {pii: {tool_args: block}}}\n"
    )
    policies = load(bundle_with_group(tmp_path / "b", entry))
    assert policies.resolve(["support"]).dlp.mode("email", "tool_args") == "block"
    assert policies.resolve(["eng"]).dlp.mode("email", "tool_args") == "monitor"
    bad = "  - group: x\n    tools: policies/eng.yaml\n    dlp: {categories: {secrets: {}}}\n"
    with pytest.raises(BundleError, match="secrets|category"):
        load(bundle_with_group(tmp_path / "c", bad))


# --------------------------------------------------------------------- DLP allowlist expiry


def _allow_group(today):
    def entry(id_, days):
        return (
            f"          - {{id: {id_}, reason: r, owner: sec, kinds: [email],\n"
            f"             expires: '{(today + timedelta(days=days)).isoformat()}',\n"
            f"             match: {{email_domain: {id_}.example.org}}}}\n"
        )

    return (
        "# textwrap.dedent keeps the indentation\n  - group: support\n    tools: policies/eng.yaml\n    models: [local]\n"
        "    dlp:\n      allow:\n" + entry("old", -1) + entry("soon", 14) + entry("later", 15)
    )


def test_expired_and_expiring_allowlist_entries_are_audited_on_start_and_reload(tmp_path):
    today = datetime.now(UTC).date()
    root = make_bundle(tmp_path / "b", extra_entries=_allow_group(today))
    app, sink, clock = gateway(tmp_path, root)

    def records(event):
        return [r["data"] for r in sink.records if r["event"] == event]

    (expired,) = records("dlp_allow_expired")
    assert expired["policy_group"] == "support"
    assert [e["id"] for e in expired["entries"]] == ["old"]
    assert [e["id"] for e in records("dlp_allow_expiring")[0]["entries"]] == ["soon"]
    make_bundle(root, revision=2, extra_entries=_allow_group(today))
    clock.t = 11
    call(app, body=chat(), headers=who("eng"))
    assert len(records("dlp_allow_expired")) == 2 and len(records("dlp_allow_expiring")) == 2


def test_bundle_verify_warns_about_allowlist_expiry(tmp_path, capsys):
    from agentsec.cli import main

    root = make_bundle(tmp_path / "b", extra_entries=_allow_group(datetime.now(UTC).date()))
    assert main(["bundle", "verify", str(root), "--public-key", str(pub(tmp_path))]) == 0
    out = capsys.readouterr().out
    assert "support: dlp.allow old expired" in out and "support: dlp.allow soon expires" in out
    assert "later" not in out


def _keyed_group(ref):
    return (
        "# textwrap.dedent keeps the indentation\n  - group: support\n    tools: policies/eng.yaml\n"
        f"    models: [local]\n    dlp:\n      fingerprint_key: '{ref}'\n"
    )


def test_bundle_verify_works_where_the_fingerprint_key_is_not_present(
    tmp_path, monkeypatch, capsys
):
    from agentsec.cli import main

    monkeypatch.delenv("AGENTSEC_TEST_DLP_KEY", raising=False)
    for ref in ("env:AGENTSEC_TEST_DLP_KEY", f"file:{tmp_path / 'missing'}"):
        root = make_bundle(tmp_path / "b", extra_entries=_keyed_group(ref))
        assert main(["bundle", "verify", str(root), "--public-key", str(pub(tmp_path))]) == 0
        out = capsys.readouterr().out
        assert "bundle ok" in out and f"dlp.fingerprint_key {ref} is not readable here" in out
        # The gateway itself still refuses to load the bundle without the key.
        with pytest.raises((BundleError, OSError), match="not set|No such file"):
            load(root)


def test_bundle_verify_still_checks_a_present_key_and_the_reference(tmp_path, monkeypatch, capsys):
    from agentsec.cli import main

    monkeypatch.setenv("AGENTSEC_TEST_DLP_KEY", "short")
    for ref in ("env:AGENTSEC_TEST_DLP_KEY", "vault:x"):
        root = make_bundle(tmp_path / "b", extra_entries=_keyed_group(ref))
        assert main(["bundle", "verify", str(root), "--public-key", str(pub(tmp_path))]) == 1
        assert "fingerprint_key" in capsys.readouterr().err
    monkeypatch.setenv("AGENTSEC_TEST_DLP_KEY", "k" * 32)
    root = make_bundle(tmp_path / "b", extra_entries=_keyed_group("env:AGENTSEC_TEST_DLP_KEY"))
    assert main(["bundle", "verify", str(root), "--public-key", str(pub(tmp_path))]) == 0
    assert "not readable here" not in capsys.readouterr().out
    (root / "policies" / "eng.yaml").write_text("version: 1\n")  # signature still checked
    monkeypatch.delenv("AGENTSEC_TEST_DLP_KEY")
    assert main(["bundle", "verify", str(root), "--public-key", str(pub(tmp_path))]) == 1


def _renderers(policy):
    """The markdown renderer of every answer validator that reads fences."""
    return {
        v.markdown_renderer
        for v in policy.output_guard.validators
        if hasattr(v, "markdown_renderer")
    }


def test_a_bundle_entry_output_markdown_renderer_reaches_its_guard(tmp_path):
    extra = (
        "# a column-0 comment, so manifest()'s dedent keeps the entry's indent\n"
        "  - group: docs\n"
        "    tools: policies/eng.yaml\n"
        "    models: [local]\n"
        "    output: {markdown_renderer: python-markdown}\n"
    )
    policies = load(make_bundle(tmp_path / "b", extra_entries=extra))
    assert _renderers(policies.resolve(["docs"])) == {"python-markdown"}
    assert _renderers(policies.resolve(["eng"])) == {"commonmark"}  # gateway default

    bad = extra.replace("python-markdown", "gfm")
    with pytest.raises(BundleError, match="markdown_renderer"):
        load(make_bundle(tmp_path / "c", extra_entries=bad))
