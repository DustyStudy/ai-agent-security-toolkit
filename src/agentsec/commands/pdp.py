"""CLI for the policy decision point: ``agentsec pdp serve|keygen`` and ``agentsec hook-remote``."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

TOKEN_ENV = "AGENTSEC_PDP_TOKEN"  # noqa: S105 - a variable name


ORDER = 130


def hook_state_dir() -> Path:
    """The default ``hook-remote --state-dir``. Resolved when the hook runs, not at import:
    with no home directory, an import-time error made every ``agentsec`` command exit 1,
    which Claude Code does not treat as a block."""
    return Path.home() / ".agentsec" / "hook-remote"


def cmd_pdp_serve(args: argparse.Namespace) -> int:
    from agentsec import profiles
    from agentsec.pdp.credentials import load_private_key
    from agentsec.pdp.engine import Engine, load_tenants
    from agentsec.pdp.server import PdpServer, load_tokens, tls_context
    from agentsec.policy import load_policy
    from agentsec.sandbox.policy import Policy, load_yaml_strict

    if bool(args.tls_cert) != bool(args.tls_key):
        print("agentsec pdp: --tls-cert and --tls-key go together", file=sys.stderr)
        return 2
    key = load_private_key(Path(args.signing_key).read_bytes()) if args.signing_key else None
    profile = profiles.resolve(args.profile)
    # The server's profile sets the tool checks too, unless the policy file names its own (as
    # the gateway's policyset.tool_policy does; an empty file is an empty policy).
    data = load_yaml_strict(Path(args.policy).read_bytes()) or {}
    policy = (
        load_policy(data, profile=profile) if isinstance(data, dict) else Policy.from_dict(data)
    )
    tokens = load_tokens(args.tokens_file)
    tenants = load_tenants(args.tenants) if args.tenants else {}
    if unknown := sorted(set(tenants) - set(tokens.values())):
        print(f"agentsec pdp: --tenants names unknown callers {unknown}", file=sys.stderr)
        return 2
    engine = Engine(
        policy,
        args.state_dir,
        profile=policy.profile,  # the file's own profile wins for the answers too
        audit=args.audit,
        signing_key=key,
        credential_ttl_s=args.credential_ttl,
        audience=args.audience,
        block_approvals=True if args.block_approvals else None,
        tenants=tenants,
    )
    tls = tls_context(args.tls_cert, args.tls_key, args.client_ca) if args.tls_cert else None
    server = PdpServer(
        (args.host, args.port),
        engine,
        tokens,
        max_body=args.max_body,
        io_timeout_s=args.io_timeout,
        max_concurrent=args.max_concurrent,
        tls=tls,
        allow_plain_http=args.allow_plain_http,
        envoy_identity_header=args.envoy_identity_header,
        caller_concurrent=args.caller_concurrent,
        requests_per_minute=args.requests_per_minute,
    )
    scheme = "https" if tls else "http"
    print(
        f"agentsec pdp: listening on {scheme}://{args.host}:{server.server_port}", file=sys.stderr
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def cmd_pdp_keygen(args: argparse.Namespace) -> int:
    from agentsec.pdp.credentials import generate_keypair

    private, public = generate_keypair()
    out = Path(args.out)
    # Created 0600 and never overwritten: a key in place may be in use.
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(private)
    pub = out.with_name(out.name + ".pub")
    pub.write_bytes(public)
    print(f"wrote {out} (private, give to the PDP) and {pub} (public, give to tool servers)")
    return 0


def _taint_unread(raw: bytes, client: Any, state_dir: str | None) -> None:
    """An event Python cannot parse (a tool result nested past its recursion limit) may be a
    result the model has already seen: taint its session, as for any unread result."""
    # Claude Code writes session_id first, but a string in the event could fake one: taint
    # every candidate rather than trust the first (tainting a wrong session only adds asks).
    head = raw[: 1 << 16].decode("utf-8", "replace")
    from agentsec.integrations.claude_code import taint_remote

    for session in dict.fromkeys(re.findall(r'"session_id"\s*:\s*"([^"\\]+)"', head)[:4]):
        taint_remote(client, session, "tool result not parsed", state_dir)


def cmd_hook_remote(args: argparse.Namespace) -> int:
    # Every failure must end in exit code 2: any other code lets the tool call through.
    try:
        from agentsec.integrations.claude_code import handle_remote
        from agentsec.pdp.client import PdpClient

        if args.token_file:
            token = Path(args.token_file).read_text(encoding="utf-8").strip()
        else:
            token = os.environ.get(TOKEN_ENV, "")
        if not token:
            raise ValueError(f"no PDP token: give --token-file or set {TOKEN_ENV}")
        client = PdpClient(args.pdp_url, token, timeout_s=args.timeout)
        if args.state_dir is None:
            args.state_dir = str(hook_state_dir())  # no home: raises, so exit 2
        raw = sys.stdin.buffer.read()
        try:
            event = json.loads(raw)
        except (ValueError, RecursionError):
            _taint_unread(raw, client, args.state_dir)
            raise
        if not isinstance(event, dict):
            raise ValueError("hook input must be a JSON object")
        result = handle_remote(
            event, client, block_approvals=args.block_approvals, state_dir=args.state_dir
        )
        if result.stdout:
            print(result.stdout, flush=True)
        if result.stderr:
            print(result.stderr, file=sys.stderr, flush=True)
        return result.exit_code
    except Exception as exc:  # noqa: BLE001 - every failure blocks
        try:
            print(f"agentsec hook-remote: blocked, {type(exc).__name__}: {exc}", file=sys.stderr)
        except OSError:
            pass
        return 2


def register(sub: argparse._SubParsersAction) -> None:
    pdp = sub.add_parser("pdp", help="Out-of-process policy decision point (see docs/PDP.md).")
    pdp_sub = pdp.add_subparsers(dest="action", required=True)

    s = pdp_sub.add_parser("serve", help="Serve the PDP HTTP API.")
    s.add_argument("--policy", required=True, help="Tool policy (YAML).")
    s.add_argument("--state-dir", required=True, help="Directory for per-session state.")
    s.add_argument(
        "--tokens-file", required=True, help="Caller tokens: one '<caller> <token>' per line."
    )
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8787)
    s.add_argument(
        "--profile",
        choices=["strict", "balanced", "monitor"],
        help="Default: $AGENTSEC_PROFILE, else balanced (agentsec.profiles).",
    )
    s.add_argument("--audit", help="Append decisions to this hash-chained audit log.")
    s.add_argument("--signing-key", help="Ed25519 private key (PEM): sign scoped credentials.")
    s.add_argument("--credential-ttl", type=int, default=120, help="Seconds, at most 300.")
    s.add_argument("--audience", default="agentsec-tools", help="Credential 'aud' claim.")
    s.add_argument("--tls-cert", help="Server certificate (PEM).")
    s.add_argument("--tls-key", help="Server private key (PEM).")
    s.add_argument("--client-ca", help="Require client certificates signed by this CA (mTLS).")
    s.add_argument(
        "--allow-plain-http",
        action="store_true",
        help="Serve plain HTTP on a non-loopback address (only behind TLS termination).",
    )
    s.add_argument("--max-body", type=int, default=1 << 20, help="Largest request body, bytes.")
    s.add_argument("--io-timeout", type=float, default=10.0, help="Socket timeout, seconds.")
    s.add_argument(
        "--max-concurrent",
        type=int,
        default=256,
        help="Connections open at once, all callers (a thread ceiling, taken before auth).",
    )
    s.add_argument("--caller-concurrent", type=int, default=16, help="Checks in flight per caller.")
    s.add_argument("--requests-per-minute", type=int, help="Checks per caller per minute.")
    s.add_argument(
        "--tenants",
        help="Per-caller policy, profile and quotas (YAML, see docs/PDP.md). Session state "
        "goes to $AGENTSEC_STATE_URL, else a SQLite file in --state-dir.",
    )
    s.add_argument(
        "--block-approvals",
        action="store_true",
        help="Answer 'block' instead of 'ask' (the default in strict and monitor).",
    )
    s.add_argument(
        "--envoy-identity-header",
        help=(
            "Header Envoy sets from the authenticated client; Envoy session state is kept per "
            "value. Needed for Envoy tool calls."
        ),
    )
    s.set_defaults(func=cmd_pdp_serve)

    k = pdp_sub.add_parser("keygen", help="Make an Ed25519 key pair for scoped credentials.")
    k.add_argument("--out", required=True, help="Private key path; the public key gets '.pub'.")
    k.set_defaults(func=cmd_pdp_keygen)

    hr = sub.add_parser(
        "hook-remote",
        help="Claude Code hook that asks a remote PDP, so local users cannot edit the policy.",
        add_help=False,  # as for 'hook': --help must not exit 0 and let a tool call through
    )
    hr.add_argument("--pdp-url", required=True, help="PDP base URL (https, or http to loopback).")
    hr.add_argument("--token-file", help=f"File holding the caller token (else ${TOKEN_ENV}).")
    hr.add_argument("--timeout", type=float, default=5.0, help="Seconds; a timeout blocks.")
    hr.add_argument(
        "--block-approvals", action="store_true", help="Block a call that needs approval."
    )
    hr.add_argument(
        "--state-dir",
        default=None,
        help=(
            "Where a taint the PDP could not take is kept until it can (default "
            "~/.agentsec/hook-remote). Keep it where the agent cannot write."
        ),
    )
    hr.set_defaults(func=cmd_hook_remote)
