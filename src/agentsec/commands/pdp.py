"""CLI for the policy decision point: ``agentsec pdp serve|keygen`` and ``agentsec hook-remote``."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import signal
import sys
from pathlib import Path
from typing import Any

TOKEN_ENV = "AGENTSEC_PDP_TOKEN"  # noqa: S105 - a variable name
KEYGEN_ENCRYPT_HELP = (
    "agentsec pdp keygen: --encrypt needs AGENTSEC_KEY_PASSPHRASE_FILE or AGENTSEC_KEY_PASSPHRASE"
)


ORDER = 130
PLAINTEXT_REDIS_HELP = (
    "Accept a redis:// state URL to a non-loopback host, or one whose query sets "
    "ssl_cert_reqs/ssl_check_hostname (only on a network you trust)."
)


def hook_state_dir() -> Path:
    """The default ``hook-remote --state-dir``. Resolved when the hook runs, not at import:
    with no home directory, an import-time error made every ``agentsec`` command exit 1,
    which Claude Code does not treat as a block."""
    return Path.home() / ".agentsec" / "hook-remote"


def cmd_pdp_serve(args: argparse.Namespace) -> int:
    from agentsec.commands.audit_keys import only_writer

    with contextlib.ExitStack() as held:
        if args.audit is not None:
            try:
                held.enter_context(only_writer(args.audit))
            except OSError as e:
                print(f"agentsec pdp: {e}", file=sys.stderr)
                return 2
        return _serve(args)


def _serve(args: argparse.Namespace) -> int:
    from agentsec import profiles
    from agentsec.pdp.auth import TokenFile
    from agentsec.pdp.credentials import load_private_key
    from agentsec.pdp.engine import Engine, load_tenants
    from agentsec.pdp.server import PdpServer, tls_context
    from agentsec.policy import load_policy
    from agentsec.sandbox.policy import Policy, load_yaml_strict

    # A blank --audit, --client-ca, --tenants or --session-key would turn that control off
    # without a word.
    for name, value in vars(args).items():
        if isinstance(value, str) and not value.strip():
            option = name.replace("_", "-")
            print(f"agentsec pdp: --{option} is empty (an unset variable?)", file=sys.stderr)
            return 2
    if bool(args.tls_cert) != bool(args.tls_key):
        print("agentsec pdp: --tls-cert and --tls-key go together", file=sys.stderr)
        return 2
    if args.client_ca and not args.tls_cert:
        print("agentsec pdp: --client-ca needs --tls-cert and --tls-key", file=sys.stderr)
        return 2
    if not (args.tokens_file or args.session_key):
        print("agentsec pdp: give --tokens-file, --session-key, or both", file=sys.stderr)
        return 2
    # A path, file:, env: or kms: spec; an encrypted PEM reads AGENTSEC_KEY_PASSPHRASE[_FILE].
    try:
        key = load_private_key(args.signing_key) if args.signing_key else None
    except (OSError, ValueError) as e:
        print(f"agentsec pdp: --signing-key: {e}", file=sys.stderr)
        return 2
    tokens = TokenFile(
        args.tokens_file,
        session_keys=Path(args.session_key).read_bytes() if args.session_key else None,
        poll_s=args.token_poll,
    )
    if hasattr(signal, "SIGHUP"):  # POSIX: `kill -HUP` re-reads the token file at once
        signal.signal(signal.SIGHUP, lambda *_: tokens.request_reload())
    profile = profiles.resolve(args.profile)
    # The server's profile sets the tool checks too, unless the policy file names its own (as
    # the gateway's policyset.tool_policy does; an empty file is an empty policy).
    data = load_yaml_strict(Path(args.policy).read_bytes()) or {}
    policy = (
        load_policy(data, profile=profile) if isinstance(data, dict) else Policy.from_dict(data)
    )
    try:
        tenants = (
            load_tenants(args.tenants, server_policy=data, server_profile=policy.profile)
            if args.tenants
            else {}
        )
    except ValueError as e:
        print(f"agentsec pdp: {e}", file=sys.stderr)
        return 2
    try:
        from agentsec.middleware.audit import AuditLogger, FileSink, log_unkeyed_start

        log = AuditLogger(FileSink(args.audit), actor="pdp") if args.audit else None
        if log is not None:
            log_unkeyed_start(log, "pdp")
        # A tenant on monitor blocks nothing for its caller: the same consent, one record.
        tenant_profiles = [
            t.profile or (t.policy.profile if t.policy is not None else None)
            for t in tenants.values()
        ]
        profiles.require_allowed(
            policy.profile,
            modes=[p for p in tenant_profiles if p],
            allow=args.allow_monitor,
            audit=log,
            component="pdp",
        )
    except (OSError, ValueError) as e:  # MonitorNotAllowed, or a bad audit setting, key or file
        print(f"agentsec pdp: {e}", file=sys.stderr)
        return 2
    from agentsec.middleware.classifier import ClassifierStartupError
    from agentsec.state import StateError

    try:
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
            allow_plaintext_redis=args.allow_plaintext_redis,
        )
    except (StateError, ClassifierStartupError) as exc:
        print(f"agentsec pdp: {exc}", file=sys.stderr)
        return 2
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
    from agentsec import keys
    from agentsec._files import create_key_pair

    key = keys.generate_private_key()
    public = keys.public_pem(key)
    out = Path(args.out)
    if args.kms_key_id:
        from agentsec.keys.kms import wrap

        raw = keys.raw_private(key)
        try:
            private = (wrap(args.kms_key_id, raw, keys.KMS_PURPOSE) + "\n").encode("ascii")
        except ValueError as e:
            print(f"agentsec pdp keygen: {e}", file=sys.stderr)
            return 2
    else:
        passphrase = keys.passphrase() if args.encrypt else None
        if args.encrypt and not passphrase:
            # The variables' names, written out: tests/test_keys.py checks they match keys.
            print(KEYGEN_ENCRYPT_HELP, file=sys.stderr)
            return 2
        private = keys.private_pem(key, passphrase)
    pub = create_key_pair(out, private, public)
    print(
        f"wrote {out} (private, give to the PDP) and {pub} (public, give to tool servers); "
        f"kid {keys.kid_for(key)}"
    )
    return 0


def cmd_pdp_mint_session(args: argparse.Namespace) -> int:
    from agentsec.keys import load_private_key
    from agentsec.pdp.auth import mint_session

    try:
        token = mint_session(
            load_private_key(args.key), args.caller, session=args.session, ttl_s=args.ttl
        )
    except (OSError, ValueError) as exc:
        print(f"agentsec pdp mint-session: {exc}", file=sys.stderr)
        return 2
    print(token)
    return 0


def cmd_pdp_clear_session(args: argparse.Namespace) -> int:
    from agentsec.commands.audit_keys import only_writer

    with contextlib.ExitStack() as held:
        if args.audit is not None:
            try:
                if not args.audit.strip():
                    raise ValueError("--audit is empty (an unset variable?)")
                held.enter_context(only_writer(args.audit))
            except (OSError, ValueError) as exc:
                print(f"agentsec pdp clear-session: {exc}; nothing was cleared", file=sys.stderr)
                return 2
        return _clear_session(args)


def _clear_session(args: argparse.Namespace) -> int:
    from agentsec.middleware.audit import AuditLogger, FileSink
    from agentsec.pdp.engine import state_url
    from agentsec.pdp.sessions import StoreSessions
    from agentsec.state import open_store

    store = None
    try:
        # Before the reset: one that cannot be recorded must not happen.
        log = AuditLogger(FileSink(args.audit), actor="operator") if args.audit else None
        url = state_url(
            args.state_dir, url=args.state_url, allow_plaintext_redis=args.allow_plaintext_redis
        )
        store = open_store(url, "pdp")
        if log is not None:
            log.log("pdp_session_clear_started", caller=args.caller, session=args.session)
    # RuntimeError: StateError, or (as ImportError) a key whose package is not installed.
    except (OSError, ValueError, ImportError, RuntimeError) as exc:
        if store is not None:
            store.close()
        print(f"agentsec pdp clear-session: {exc}; nothing was cleared", file=sys.stderr)
        return 2
    try:
        cleared = StoreSessions(store).clear(args.caller, session=args.session)
    except Exception as exc:  # noqa: BLE001 - sqlite3 and redis errors share no other base class
        print(
            f"agentsec pdp clear-session: {exc}; the session may not have been cleared: run it "
            "again",
            file=sys.stderr,
        )
        return 2
    finally:
        store.close()
    print(
        f"agentsec pdp: {'cleared' if cleared else 'no session for'} {args.caller}"
        + (f" session {args.session}" if args.session else ""),
        file=sys.stderr,
    )
    if log is not None:
        try:
            log.log(
                "pdp_session_cleared", caller=args.caller, session=args.session, cleared=cleared
            )
        except (OSError, ValueError) as exc:
            print(
                f"agentsec pdp clear-session: the result is not on the record: {exc}",
                file=sys.stderr,
            )
            return 2
    return 0 if cleared else 1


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
    from agentsec.integrations import hook_deadline

    dog: hook_deadline.Watchdog | None = None
    try:
        dog = hook_deadline.Watchdog(
            hook_deadline.seconds(getattr(args, "deadline", None)), "hook-remote"
        )
        from agentsec.integrations import claude_code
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
        cap = claude_code.MAX_EVENT_BYTES
        raw = sys.stdin.buffer.read(cap + 1)
        try:
            if len(raw) > cap:
                raise ValueError(f"hook input over {cap} bytes")
            event = json.loads(raw)
        except (ValueError, RecursionError):
            _taint_unread(raw, client, args.state_dir)
            raise
        if not isinstance(event, dict):
            raise ValueError("hook input must be a JSON object")
        sid, state_dir = event.get("session_id"), args.state_dir
        if isinstance(sid, str) and sid:
            # A timed-out PostToolUse result may already be in the model's context. The local
            # marker only (no PDP call, which could hang): replayed before the next tool call.
            dog.on_expire = lambda: claude_code.mark_taint(state_dir, sid, "hook deadline passed")
        result = handle_remote(
            event, client, block_approvals=args.block_approvals, state_dir=args.state_dir
        )
        if not dog.claim():
            return 2  # the deadline passed first: the watchdog is ending the process
        if result.stdout:
            print(result.stdout, flush=True)
        if result.stderr:
            print(result.stderr, file=sys.stderr, flush=True)
        return result.exit_code
    except Exception as exc:  # noqa: BLE001 - every failure blocks
        if dog is not None and not dog.claim():
            return 2
        try:
            print(f"agentsec hook-remote: blocked, {type(exc).__name__}: {exc}", file=sys.stderr)
        except OSError:
            pass
        return 2


def register(sub: argparse._SubParsersAction) -> None:
    from agentsec.commands.hook import add_deadline, not_empty

    pdp = sub.add_parser("pdp", help="Out-of-process policy decision point (see docs/PDP.md).")
    pdp_sub = pdp.add_subparsers(dest="action", required=True)

    s = pdp_sub.add_parser("serve", help="Serve the PDP HTTP API.")
    s.add_argument("--policy", required=True, help="Tool policy (YAML).")
    s.add_argument(
        "--state-dir", required=True, type=not_empty, help="Directory for per-session state."
    )
    s.add_argument(
        "--tokens-file",
        type=not_empty,
        help=(
            "Caller tokens: one '<caller> <token> [expires=<ISO time>]' per line; re-read when "
            "it changes (and on SIGHUP), so tokens rotate without a restart."
        ),
    )
    s.add_argument(
        "--session-key",
        type=not_empty,
        help="Public key PEM (one or more keys) that verifies per-session credentials "
        "from 'agentsec pdp mint-session'.",
    )
    s.add_argument(
        "--token-poll", type=float, default=2.0, help="Seconds between token file checks."
    )
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8787)
    s.add_argument(
        "--profile",
        choices=["strict", "balanced", "monitor"],
        help="Default: $AGENTSEC_PROFILE, else balanced (agentsec.profiles).",
    )
    s.add_argument(
        "--audit",
        type=not_empty,
        help="Append decisions to this hash-chained audit log. No other process may write it.",
    )
    from agentsec.profiles import add_allow_monitor

    add_allow_monitor(s)
    s.add_argument(
        "--signing-key",
        type=not_empty,
        help="Ed25519 private key that signs scoped credentials: a PEM path (encrypted: "
        "AGENTSEC_KEY_PASSPHRASE_FILE) or kms:PATH / env:NAME (docs/KEYS.md).",
    )
    s.add_argument("--credential-ttl", type=int, default=120, help="Seconds, at most 300.")
    s.add_argument("--audience", default="agentsec-tools", help="Credential 'aud' claim.")
    s.add_argument("--tls-cert", type=not_empty, help="Server certificate (PEM).")
    s.add_argument("--tls-key", type=not_empty, help="Server private key (PEM).")
    s.add_argument(
        "--client-ca",
        type=not_empty,
        help="Require client certificates signed by this CA (mTLS). Needs --tls-cert.",
    )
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
        help="Open connections accepted before authentication (per-caller quotas limit work "
        "after auth).",
    )
    s.add_argument("--caller-concurrent", type=int, default=16, help="Checks in flight per caller.")
    s.add_argument("--requests-per-minute", type=int, help="Checks per caller per minute.")
    s.add_argument(
        "--tenants",
        type=not_empty,
        help="Per-caller policy, profile and quotas (YAML 'version: 1', schema "
        "agentsec/schemas/tenants-v1.json). Session state goes to $AGENTSEC_STATE_URL, else a "
        "SQLite file in --state-dir.",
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
    s.add_argument(
        "--allow-plaintext-redis",
        action="store_true",
        help=PLAINTEXT_REDIS_HELP,
    )
    s.set_defaults(func=cmd_pdp_serve)

    k = pdp_sub.add_parser("keygen", help="Make an Ed25519 key pair for scoped credentials.")
    k.add_argument("--out", required=True, help="Private key path; the public key gets '.pub'.")
    k.add_argument(
        "--encrypt",
        action="store_true",
        help="Encrypt the PEM with the passphrase in AGENTSEC_KEY_PASSPHRASE_FILE "
        "(or AGENTSEC_KEY_PASSPHRASE); never pass it on the command line.",
    )
    k.add_argument(
        "--kms-key-id",
        type=not_empty,
        help="Write the key wrapped by this AWS KMS key (ARN or alias) instead of a PEM; "
        "load it as kms:PATH. Needs the aws-kms extra.",
    )
    k.set_defaults(func=cmd_pdp_keygen)

    m = pdp_sub.add_parser(
        "mint-session",
        help="Mint a short-lived per-session PDP credential (run it outside the agent).",
    )
    m.add_argument("--key", required=True, help="Session signing key: PEM path, kms: or env:.")
    m.add_argument("--caller", required=True, help="Caller name the PDP will see.")
    m.add_argument(
        "--session", type=not_empty, help="Session id the credential binds (recommended)."
    )
    m.add_argument("--ttl", type=int, default=3600, help="Seconds, at most 86400.")
    m.set_defaults(func=cmd_pdp_mint_session)

    c = pdp_sub.add_parser(
        "clear-session",
        help="Operator reset: drop a caller's session taint and call counts (exit 1 if none).",
    )
    where = c.add_mutually_exclusive_group(required=True)
    where.add_argument(
        "--state-dir", type=not_empty, help="The PDP's --state-dir ($AGENTSEC_STATE_URL wins)."
    )
    where.add_argument(
        "--state-url", type=not_empty, help="State store URL (sqlite:///..., redis://...)."
    )
    c.add_argument("--caller", required=True, help="Caller name, as in the tokens file.")
    c.add_argument("--session", type=not_empty, help="Session id a per-session credential bound.")
    c.add_argument(
        "--audit",
        help="Append the reset to this hash-chained audit log: a file of its own, not the PDP's.",
    )
    c.add_argument("--allow-plaintext-redis", action="store_true", help=PLAINTEXT_REDIS_HELP)
    c.set_defaults(func=cmd_pdp_clear_session)

    hr = sub.add_parser(
        "hook-remote",
        help="Claude Code hook that asks a remote PDP, so local users cannot edit the policy.",
        add_help=False,  # as for 'hook': --help must not exit 0 and let a tool call through
    )
    hr.add_argument("--pdp-url", required=True, help="PDP base URL (https, or http to loopback).")
    hr.add_argument(
        "--token-file",
        type=not_empty,
        help=f"File holding the caller token (else ${TOKEN_ENV}).",
    )
    hr.add_argument("--timeout", type=float, default=5.0, help="Seconds; a timeout blocks.")
    hr.add_argument(
        "--block-approvals", action="store_true", help="Block a call that needs approval."
    )
    hr.add_argument(
        "--state-dir",
        type=not_empty,
        default=None,
        help=(
            "Where a taint the PDP could not take is kept until it can (default "
            "~/.agentsec/hook-remote). Keep it where the agent cannot write."
        ),
    )
    add_deadline(hr)
    hr.set_defaults(func=cmd_hook_remote)
