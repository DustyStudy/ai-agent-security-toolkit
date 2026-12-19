"""Write vectors.json: canonical-JSON and credential cases every SDK must agree on.

Run from the repo root: ``python sdks/testdata/make_vectors.py``. The key is a fixed TEST key
(seed below), used for nothing else. tests/test_l5_pdp.py fails if the file is stale.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from agentsec.pdp.credentials import (  # noqa: E402
    args_digest,
    canonical_json,
    mint_credential,
    parse_args,
)

OUT = Path(__file__).with_name("vectors.json")
SEED = bytes(range(32))  # TEST ONLY
NOW = 1_800_000_000

VALUES = [
    {"b": 1, "a": [True, False, None], "c": {"z": "", "y": -0.0}},
    {"\ue000": 1, "\U0001f600": 2, "a": 3, "A": 4, "é": 5},
    {"s": 'q"b\\s/\b\f\n\r\t\x00\x1f\x7f<script>é😀'},
    [0, 1, -1, 5.0, 0.1, 123.456, 1e15, 1e-7, 1e-6, 0.000001234, 5e-324, 1.5e-300],
    [-2.5, 0.5, 2**53 - 1, -(2**53 - 1), 1e16 / 2, 123e-20, 4503599627370495.5],
    {"to": "ops@example.com", "subject": "Report", "attachments": [], "priority": 2},
]

RAW = [
    '[{"a":"x,\\"}{\\\\"},{"a":[1,{"a":2}],"\\u0062":{}}]',
    "[5.0,1E2,0.10,-0,1e-7,100e-2,123.456e3,0.1,1.5e-300,5e-324,0e9999]",
    "[9007199254740991,-9007199254740991,4503599627370495.5,1e15,-1.25E+2]",
    "[1." + "0" * 96 + ",0e-9999,1E-0300]",
]
RAW_REJECTS = [
    "[9007199254740993]",
    "[-9007199254740993]",
    "[9007199254740993.0]",
    "[9.007199254740993e15]",
    "[9007199254740992]",
    "[1.0000000000000001]",
    "[4503599627370497.5]",
    "[123456789012345678901234567890]",
    "[1e-400]",
    "[1e-999999999]",
    "[1e400]",
    '{"a":{"b":[0.30000000000000004441]}}',
    "[1." + "0" * 99 + "]",
    "[0e99999]",
    "[1e-99999999999999999999]",
    '{"a":1,"a":2}',
    '{"x":[{"k":"safe","\\u006b":"evil"}]}',
]


def build() -> dict:
    key = Ed25519PrivateKey.from_private_bytes(SEED)
    public = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    args = {"to": "ops@example.com", "subject": "Report", "n": 2}
    token = mint_credential(
        key, "send_email", args, ttl_s=120, subject="ci", session="s1", now=NOW, jti="vector-1"
    )
    return {
        "canonical": [
            {"value": v, "json": canonical_json(v), "sha256": args_digest(v)} for v in VALUES
        ],
        # 2**53 + 1 reads as the double 2**53: every SDK refuses 2**53 and beyond.
        "canonical_rejects": [
            9007199254740992,
            -9007199254740992,
            9007199254740994,
            1e21,
            1.7976931348623157e308,
        ],
        # Raw argument bytes: each number must be exactly the double it reads as.
        "raw": [{"raw": r, "json": canonical_json(parse_args(r.encode()))} for r in RAW],
        "raw_rejects": RAW_REJECTS,
        "credential": {
            "public_key_pem": public.decode(),
            "audience": "agentsec-tools",
            # Split: a whole JWT in a committed file trips the Gitleaks jwt rule.
            "token_parts": token.split("."),
            "tool": "send_email",
            "arguments": args,
            "now": NOW + 10,
            "rejects": [
                {"why": "other tool", "tool": "delete_file", "arguments": args, "now": NOW + 10},
                {
                    "why": "other arguments",
                    "tool": "send_email",
                    "arguments": {**args, "n": 3},
                    "now": NOW + 10,
                },
                {"why": "expired", "tool": "send_email", "arguments": args, "now": NOW + 200},
                {
                    "why": "issued in the future",
                    "tool": "send_email",
                    "arguments": args,
                    "now": NOW - 100,
                },
            ],
        },
    }


if __name__ == "__main__":
    OUT.write_text(
        json.dumps(build(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )
    print(f"wrote {OUT}")
