"""``agentsec honeytoken``: generate honeytokens and check text for them."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from agentsec.middleware.honeytoken import KINDS, Honeytokens, generate

ORDER = 100


def cmd_honeytoken(args: argparse.Namespace) -> int:
    path = Path(args.file)
    if args.action == "generate":
        existing = list(Honeytokens.load(path)) if path.exists() else []
        new = [generate(args.kind, note=args.note, domain=args.domain) for _ in range(args.count)]
        Honeytokens([*existing, *new]).save(path)
        for t in new:  # the values are meant to be planted, so they are printed
            print(f"{t.id}\t{t.kind}\t{t.value}")
        print(
            f"saved {len(new)} to {path}; keep this file out of the agent's reach", file=sys.stderr
        )
        return 0
    found = Honeytokens.load(path).find(sys.stdin.read())
    for t in found:
        print(f"{t.id}\t{t.kind}\t{t.note}")
    return 1 if found else 0


def register(subparsers: argparse._SubParsersAction) -> None:
    h = subparsers.add_parser("honeytoken", help="Generate honeytokens or find them in text.")
    h_sub = h.add_subparsers(dest="action", required=True)
    g = h_sub.add_parser("generate", help="Add new honeytokens to a token file and print them.")
    g.add_argument("file", help="token file (JSON), created if missing")
    g.add_argument("--kind", choices=KINDS, default="api_key")
    g.add_argument("--count", type=int, default=1)
    g.add_argument("--note", default="", help="where you will plant it")
    g.add_argument("--domain", default="example.invalid", help="host for url and email kinds")
    c = h_sub.add_parser("check", help="Read text on stdin; exit 1 and list any honeytoken in it.")
    c.add_argument("file", help="token file (JSON)")
    h.set_defaults(func=cmd_honeytoken)
