"""``agentsec dlp hash``."""

from __future__ import annotations

import argparse
import getpass
import sys
from typing import Any, cast

from agentsec.middleware.dlp import DlpConfigError, allow_digest, resolve_key
from agentsec.middleware.redact import find_sensitive, fold
from agentsec.middleware.validators.base import redact_hmac, redact_key

ORDER = 90


def cmd_dlp_hash(args: argparse.Namespace) -> int:
    """HMAC-SHA256 of one value from stdin under the policy's ``fingerprint_key``, for a
    ``dlp.allow`` entry's ``match.hmac_sha256``. Keyed, because a plain hash of a password or
    SSN in the policy bundle is reversed by trying every value.

    The value is never echoed or printed: from a terminal it is read without echo (so it is
    not in shell history), and only the digest goes to stdout.
    """
    try:
        key = resolve_key(args.key)
    except (DlpConfigError, OSError) as e:
        print(f"error: --key: {e}", file=sys.stderr)
        return 2
    if sys.stdin.isatty():
        value = getpass.getpass("value to hash (not echoed): ")
    else:
        # Bytes, decoded as UTF-8: the gateway hashes value.encode(), whatever the locale.
        value = sys.stdin.buffer.read().decode("utf-8")
        # One trailing newline is the shell's (echo, a file's last line), not the value's.
        value = value[:-2] if value.endswith("\r\n") else value.removesuffix("\n")
    if args.purpose == "redact":
        # value_hmac / host_hmac in violation details: the exact text, not folded.
        if not value:
            print("error: no value on stdin", file=sys.stderr)
            return 2
        print(redact_hmac(cast(bytes, redact_key(key)), value))
        return 0
    # The gateway hashes the matched span folded (invisible characters dropped, fullwidth and
    # other compatibility forms made plain), so the allowlist entry must hold the same.
    value = fold(value)
    if not value:
        print("error: no value on stdin", file=sys.stderr)
        return 2
    print(allow_digest(key, value))
    kinds = [
        f.kind
        for f in find_sensitive(value, include_email=True, max_scan_chars=len(value))
        if f.start == 0 and f.end == len(value)
    ]
    if kinds:
        print(f"matches built-in kind {kinds[0]}", file=sys.stderr)
    else:
        print(
            "warning: no built-in detector matches the whole value (custom detectors are not "
            "checked here). The allowlist compares the exact span a detector matched: for "
            "cards and SSNs that includes the spaces or dashes.",
            file=sys.stderr,
        )
    return 0


def register(sub: Any) -> None:
    d = sub.add_parser("dlp", help="Data-loss prevention utilities.")
    d_sub = d.add_subparsers(dest="action", required=True)
    dh = d_sub.add_parser(
        "hash", help="Print the keyed hash of a value from stdin, for dlp.allow match.hmac_sha256."
    )
    dh.add_argument(
        "--key", required=True, help="the policy's dlp.fingerprint_key, as env:NAME or file:/path"
    )
    dh.add_argument(
        "--purpose",
        choices=("allow", "redact"),
        default="allow",
        help="allow: dlp.allow match.hmac_sha256 (default); redact: the 16-hex value_hmac or "
        "host_hmac of a violation detail",
    )
    dh.set_defaults(func=cmd_dlp_hash)
