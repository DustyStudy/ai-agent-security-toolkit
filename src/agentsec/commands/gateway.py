"""Gateway commands: ``serve``, ``probe-isolation``, ``bundle``, ``policy-drift``, ``egress``."""

from __future__ import annotations

import argparse
import contextlib
import json
import math
import sys
import time
from collections import Counter
from pathlib import Path
from typing import TYPE_CHECKING, Any

from agentsec import profiles
from agentsec.sandbox import PolicyError

if TYPE_CHECKING:
    from agentsec.gateway import GatewayConfig

ORDER = 80


def cmd_serve(args: argparse.Namespace) -> int:
    from agentsec.gateway import ConfigError, load_config
    from agentsec.sandbox.policy import PolicyError

    if args.allow_monitor:
        profiles.allow_monitor_flag()
    try:
        config = load_config(args.config)
    except (ConfigError, PolicyError, OSError) as e:
        print(f"invalid gateway config: {e}", file=sys.stderr)
        return 2
    if config.egress is not None:
        from agentsec.gateway.feeds import FeedError, verify_feed
        from agentsec.sandbox.blocklist import parse_feed

        try:
            # Read-only here; the gateway also refuses to start on a bad feed.
            for fc in config.egress.feeds:
                data, _ = verify_feed(fc.file, fc.name, config.egress.public_key, time.time())
                parse_feed(data, fc.kind, fc.name)
        except (FeedError, ValueError) as e:
            print(f"invalid gateway config: egress: {e}", file=sys.stderr)
            return 2
    if args.check:
        from agentsec.gateway.app import check_startup

        try:
            check_startup(config)  # what serve refuses at start-up, without connecting
        except ConfigError as e:
            print(f"invalid gateway config: {e}", file=sys.stderr)
            return 2
        print(f"config ok: {len(config.upstreams)} upstream(s), policy {config.policies.revision}")
        return 0
    from agentsec.commands.audit_keys import only_writer

    with contextlib.ExitStack() as held:
        try:
            held.enter_context(only_writer(config.audit_file))
        except OSError as e:
            print(f"invalid gateway config: audit: {e}", file=sys.stderr)
            return 2
        return _serve(config)


def _serve(config: GatewayConfig) -> int:
    from agentsec.gateway import ConfigError, serve

    if config.bundle is not None and config.bundle.state_file is not None:
        from agentsec.gateway.bundle import write_state

        try:
            # Before the bundle is enforced, and only here: load_config has other callers.
            write_state(config.bundle.state_file, config.policies)
        except OSError as e:
            print(f"invalid gateway config: bundle: {e}", file=sys.stderr)
            return 2
    from agentsec.middleware.classifier import ClassifierStartupError

    try:
        serve(config)
    except ConfigError as e:  # found at start-up: a secret that is missing or unusable
        print(f"invalid gateway config: {e}", file=sys.stderr)
        return 2
    except ClassifierStartupError as e:  # strict, the extra installed, the model unusable
        print(f"agentsec serve: {e}", file=sys.stderr)
        return 2
    return 0


def _seconds(text: str) -> float:
    """A finite, positive number of seconds (``nan`` and ``inf`` parse as floats)."""
    value = float(text)
    if not math.isfinite(value) or value <= 0:
        raise argparse.ArgumentTypeError(f"{text!r}: must be a finite number above 0")
    return value


def cmd_probe_isolation(args: argparse.Namespace) -> int:
    from agentsec.gateway.config import ConfigError, load_config, unread_key
    from agentsec.gateway.probe import endpoint_origin, probe_endpoints, probe_isolation

    if not args.config and not args.endpoint:
        print("probe-isolation needs --config, --endpoint or both", file=sys.stderr)
        return 2
    try:
        urls = list(args.endpoint)
        for u in urls:
            endpoint_origin(u)  # refuse a bad URL before anything is contacted
    except ValueError as e:
        print(f"invalid --endpoint: {e}", file=sys.stderr)
        return 2
    rows: list[dict[str, str | int]] = []
    if args.config:
        try:
            # A client workstation has no DLP fingerprint key, and the probe never uses one.
            config = load_config(args.config, dlp_key_resolver=unread_key)
            rows = probe_isolation(config, args.timeout, args.gateway_host)
        except (ConfigError, PolicyError, OSError, ValueError) as e:  # a bad port or host
            print(f"invalid gateway config: {e}", file=sys.stderr)
            return 2
    # Upstreams get the TCP connect only, never a request: pass one as --endpoint to ask it.
    endpoints = probe_endpoints(urls, args.timeout) if urls else []
    status = Counter([str(r["status"]) for r in rows] + [r["status"] for r in endpoints])
    if args.json:
        doc: dict[str, object] = {"upstreams": rows}
        if endpoints:
            doc["endpoints"] = endpoints
        print(json.dumps(doc, indent=2))
    else:
        for r in rows:
            print(f"{str(r['status']).upper()} {r['kind']} {r['name']} "
                  f"{r['host']}:{r['port']}: {r['detail']}")  # fmt: skip
        for ep in endpoints:
            print(f"{ep['status'].upper().replace('_', ' ')} endpoint {ep['url']}: {ep['detail']}")
        if args.config:
            print(f"{status['reachable']} reachable, {status['isolated']} isolated, "
                  f"{status['unchecked']} unchecked")  # fmt: skip
        if endpoints:
            print(f"{status['open']} open, {status['auth_required']} auth required, "
                  f"{status['unreachable']} unreachable, {status['unknown']} unknown")  # fmt: skip
    # Reachable or open is the finding; unchecked or unknown is not a pass either.
    if status["reachable"] or status["open"]:
        return 1
    return 2 if status["unchecked"] or status["unknown"] else 0


def cmd_bundle(args: argparse.Namespace) -> int:
    from agentsec.gateway.bundle import BundleError, load_bundle, load_public_key, sign_bundle
    from agentsec.gateway.config import ConfigError, placeholder_key_resolver, resolve_secret

    try:
        if args.action == "sign":
            # A reference, never the key on the command line: argv is visible to other users.
            out = sign_bundle(args.dir, resolve_secret(args.key).encode())
            print(f"signed: {out}")
        else:
            unavailable: list[str] = []
            with open(args.public_key, "rb") as fh:
                policies = load_bundle(
                    args.dir,
                    load_public_key(fh.read()),
                    resolve_secret=placeholder_key_resolver(unavailable),
                )
            groups = ", ".join(g.group for g in policies.groups)
            print(f"bundle ok: {policies.revision}, expires {policies.expires}, groups {groups}")
            for ref in dict.fromkeys(unavailable):
                print(
                    f"  note: dlp.fingerprint_key {ref} is not readable here; the gateway "
                    "checks it when it loads the bundle"
                )
            for g in policies.groups:
                expired, soon = g.dlp.allow_expiry()
                for e in expired:
                    print(f"  warning: {g.group}: dlp.allow {e.id} expired {e.expires}")
                for e in soon:
                    print(f"  warning: {g.group}: dlp.allow {e.id} expires {e.expires}")
    except (BundleError, ConfigError, OSError, ValueError) as e:
        print(f"bundle {args.action} failed: {e}", file=sys.stderr)
        return 1
    return 0


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    doc = dict(pairs)
    if len(doc) != len(pairs):
        raise ValueError("duplicate key")
    return doc


def _drift(path: Path, expected: str, monitored: list[str], allowed: list[str]) -> list[str]:
    """What is wrong with one replica's ``/readyz`` answer. Empty only for a complete match."""
    try:
        answer = json.loads(path.read_bytes(), object_pairs_hook=_no_duplicates)
    except (OSError, ValueError, RecursionError):  # also empty: the replica did not answer
        return ["no readable /readyz answer"]
    if not isinstance(answer, dict):
        return ["not a /readyz answer"]
    problems = []
    # The file name says who was asked; a second copy of another replica's answer must not pass.
    if answer.get("replica_id") != path.stem:
        problems.append(f"answered as replica {json.dumps(answer.get('replica_id'))}")
    if answer.get("status") != "ready":
        problems.append(f"not ready: {json.dumps(answer.get('status'))}")
    if answer.get("policy_rev") != expected:
        problems.append(f"runs policy {json.dumps(answer.get('policy_rev'))}")
        monitored = []  # known for the expected bundle only
    groups = answer.get("monitor_groups")
    if not isinstance(groups, list) or not all(isinstance(g, str) for g in groups):
        problems.append("monitor_groups is missing or malformed")
        groups = []
    if extra := sorted({*groups, *monitored} - set(allowed)):
        problems.append(f"in monitor mode: {json.dumps(extra)}")
    return problems


def cmd_policy_drift(args: argparse.Namespace) -> int:
    from agentsec.gateway.bundle import BundleError, load_bundle, load_public_key
    from agentsec.gateway.config import placeholder_key_resolver

    expected, monitored = args.revision, []
    try:
        if (args.bundle is None) != (args.public_key is None):
            raise ValueError("--bundle and --public-key go together")
        if args.bundle is not None:
            with open(args.public_key, "rb") as fh:
                policies = load_bundle(
                    args.bundle,
                    load_public_key(fh.read()),
                    resolve_secret=placeholder_key_resolver([]),
                    profile=profiles.DEFAULT,  # not this machine's AGENTSEC_PROFILE
                )
            expected = policies.revision
            # /readyz lists a group's own mode, not a tool policy with `profile: monitor`.
            monitored = [
                g.group for g in policies.groups if g.mode == "monitor" or g.policy.monitor
            ]
        if not expected.strip():
            raise ValueError("--revision is empty (an unset variable?)")
        names = [Path(f).stem for f in args.answers]
        if len(set(names)) != len(names):
            raise ValueError("two answers for one replica")
    except (BundleError, OSError, ValueError) as e:
        print(f"policy-drift failed: {e}", file=sys.stderr)
        return 2
    if args.bundle is None:
        print("note: a tool policy that sets `profile: monitor` is not in /readyz, so it is not "
              "checked here; --bundle checks it", file=sys.stderr)  # fmt: skip
    print(f"expected {json.dumps(expected)[1:-1]}")
    drifted = False
    for name, file in zip(names, args.answers, strict=True):
        problems = _drift(Path(file), expected, monitored, args.allow_monitor_group)
        drifted |= bool(problems)
        print(f"{'DRIFT' if problems else 'OK'} {json.dumps(name)[1:-1]}"
              f"{': ' if problems else ''}{'; '.join(problems)}")  # fmt: skip
    return int(drifted)


def cmd_egress(args: argparse.Namespace) -> int:
    from agentsec.gateway.bundle import BundleError, load_public_key
    from agentsec.gateway.config import ConfigError, resolve_secret
    from agentsec.gateway.feeds import FeedError, sign_feed, verify_feed
    from agentsec.sandbox.blocklist import parse_feed

    try:
        if args.action == "sign-feed":
            with open(args.file, "rb") as fh:
                parse_feed(
                    fh.read(), args.kind, args.name
                )  # never sign a file the gateway would refuse
            out = sign_feed(args.file, resolve_secret(args.key).encode(), args.name)
            print(f"signed: {out}")
        else:
            if args.public_key is not None:
                if not args.public_key.strip():  # read as left out, it would skip the check
                    raise ValueError("--public-key is empty (an unset variable?)")
                with open(args.public_key, "rb") as fh:
                    key = load_public_key(fh.read())
                data, _ = verify_feed(args.file, args.name, key, time.time())
            else:
                with open(args.file, "rb") as fh:
                    data = fh.read()
            feed = parse_feed(data, args.kind, args.name)
            print(f"feed ok: {feed.entries} entries, sha256 {feed.sha256}")
    except (FeedError, BundleError, ConfigError, OSError, ValueError) as e:
        print(f"egress {args.action} failed: {e}", file=sys.stderr)
        return 1
    return 0


def register(sub: Any) -> None:
    sv = sub.add_parser("serve", help="Run the policy-enforcing gateway (the gateway extra).")
    sv.add_argument("--config", required=True, help="gateway YAML config")
    sv.add_argument("--check", action="store_true", help="validate the config and exit")
    profiles.add_allow_monitor(sv)
    sv.set_defaults(func=cmd_serve)

    pi = sub.add_parser(
        "probe-isolation",
        help="From a client or CI runner (not the gateway host): check that the gateway's "
        "upstreams refuse direct TCP connections, and that model endpoints refuse "
        "unauthenticated use. Exit 1 if any is reachable or open.",
    )
    pi.add_argument("--config", help="gateway YAML config")
    pi.add_argument(
        "--endpoint",
        action="append",
        default=[],
        metavar="URL",
        help="a model server (http://127.0.0.1:11434): GET its model-list routes with no "
        "credentials; repeatable. Exit 1 if one answers",
    )
    pi.add_argument(
        "--timeout",
        type=_seconds,
        default=3.0,
        help="seconds per connect, and per --endpoint in all (default 3)",
    )
    pi.add_argument(
        "--gateway-host",
        help="the gateway's address as clients see it: upstreams with a loopback URL are "
        "probed there (without it they are unchecked, exit 2)",
    )
    pi.add_argument("--json", action="store_true", help="print JSON instead of lines")
    pi.set_defaults(func=cmd_probe_isolation)

    b = sub.add_parser("bundle", help="Sign or verify a gateway policy bundle.")
    b_sub = b.add_subparsers(dest="action", required=True)
    bs = b_sub.add_parser("sign", help="Write manifest.sig for a bundle directory.")
    bs.add_argument("dir")
    bs.add_argument(
        "--key", required=True, help="Ed25519 private key PEM as env:NAME or file:/path"
    )
    bv = b_sub.add_parser("verify", help="Verify a bundle's signature, hashes and contents.")
    bv.add_argument("dir")
    bv.add_argument("--public-key", required=True, help="Ed25519 public key PEM file")
    b.set_defaults(func=cmd_bundle)

    pd = sub.add_parser(
        "policy-drift",
        help="Compare the intended policy with each gateway replica's saved /readyz answer. "
        "Exit 1 if any differs, is not ready, did not answer or is in monitor mode.",
    )
    want = pd.add_mutually_exclusive_group(required=True)
    want.add_argument(
        "--revision", help="the full policy_rev, as printed by `serve --check` or `bundle verify`"
    )
    want.add_argument("--bundle", metavar="DIR", help="the signed bundle that should be running")
    pd.add_argument("--public-key", help="Ed25519 public key PEM file, with --bundle")
    pd.add_argument(
        "--allow-monitor-group",
        action="append",
        default=[],
        metavar="GROUP",
        help="a group that may be in monitor mode; repeatable. '*' is the group named '*' only",
    )
    pd.add_argument(
        "answers",
        nargs="+",
        metavar="REPLICA_ID.json",
        help="one file per replica that should be running; empty if it did not answer",
    )
    pd.set_defaults(func=cmd_policy_drift)

    eg = sub.add_parser("egress", help="Sign or check a gateway egress blocklist feed.")
    eg_sub = eg.add_subparsers(dest="action", required=True)
    for action, help_text in (
        ("sign-feed", "Validate a feed file and write FILE.sig (run where the feed key lives)."),
        ("check-feed", "Parse a feed file, and verify FILE.sig when --public-key is given."),
    ):
        ep = eg_sub.add_parser(action, help=help_text)
        ep.add_argument("file")
        ep.add_argument("--kind", required=True, choices=["ip", "domain"])
        ep.add_argument("--name", required=True, help="the list name in egress.blocklists")
        if action == "sign-feed":
            ep.add_argument(
                "--key", required=True, help="Ed25519 private key PEM as env:NAME or file:/path"
            )
        else:
            ep.add_argument("--public-key", help="Ed25519 public key PEM file of the feed key")
    eg.set_defaults(func=cmd_egress)
