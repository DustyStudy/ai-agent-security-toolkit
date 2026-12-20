"""RekorAnchor.check_answer against a real rekor.sigstore.dev entry and the real log key.

The fixture is a third party's ``dsse`` entry, so the body-equals-submission check
(``_same_entry``) cannot match it and is stubbed; every other check runs on real bytes.
See tests/fixtures/rekor/README.md for where the files came from.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path

import pytest

from agentsec.middleware.anchor import (
    SIG_ALG,
    RekorAnchor,
    _log_key,
    generate_signing_key,
)

FIX = Path(__file__).parent / "fixtures" / "rekor"
LOG_PEM = (FIX / "publicKey.pem").read_bytes()
ANSWER = json.loads((FIX / "entry-4497203114.json").read_text(encoding="utf-8"))
CHECKPOINT = {"seq": 1, "hash": "h", "sig_alg": SIG_ALG, "sig": "unused"}


@pytest.fixture
def anchor(monkeypatch):
    monkeypatch.setattr(RekorAnchor, "_same_entry", staticmethod(lambda logged, sent: True))
    return RekorAnchor(generate_signing_key()[1], log_public_pem=LOG_PEM)


def _entry(answer):
    ((_, e),) = answer.items()
    return e


def _flip_b64(text: str, byte: int = 10) -> str:
    raw = bytearray(base64.b64decode(text))
    raw[byte] ^= 1
    return base64.b64encode(bytes(raw)).decode()


def _flip_hex(text: str) -> str:
    raw = bytearray(bytes.fromhex(text))
    raw[0] ^= 1
    return raw.hex()


def test_log_id_is_sha256_of_the_published_key():
    key, der = _log_key(LOG_PEM)
    assert key.curve.name == "secp256r1"
    assert _entry(ANSWER)["logID"] == hashlib.sha256(der).hexdigest()


def test_real_answer_verifies(anchor):
    assert anchor.check_answer(copy.deepcopy(ANSWER), CHECKPOINT) == ""


def test_real_answer_has_the_sharded_and_prefixed_shape():
    """What the checks rely on: a tree-id-prefixed uuid, a global logIndex differing from the
    shard-local proof index, and a note with no extra lines between root and signature."""
    ((uuid, e),) = ANSWER.items()
    assert len(uuid) == 80
    proof = e["verification"]["inclusionProof"]
    assert e["logIndex"] != proof["logIndex"]
    assert proof["checkpoint"].startswith("rekor.sigstore.dev - ")


def _tamper(fn):
    answer = copy.deepcopy(ANSWER)
    fn(_entry(answer))
    return answer


def _set_proof_hash(e):
    e["verification"]["inclusionProof"]["hashes"][3] = _flip_hex(
        e["verification"]["inclusionProof"]["hashes"][3]
    )


def _set_sig(e):
    e["verification"]["signedEntryTimestamp"] = _flip_b64(e["verification"]["signedEntryTimestamp"])


def _note_sig(e):
    p = e["verification"]["inclusionProof"]
    text, _, sig_line = p["checkpoint"].partition("\n\n")
    head, b64 = sig_line.rstrip("\n").rsplit(" ", 1)
    p["checkpoint"] = f"{text}\n\n{head} {_flip_b64(b64)}\n"


def _note_size(e):
    p = e["verification"]["inclusionProof"]
    p["checkpoint"] = p["checkpoint"].replace(f"\n{p['treeSize']}\n", f"\n{p['treeSize'] + 1}\n")


def _root(e):
    p = e["verification"]["inclusionProof"]
    p["rootHash"] = _flip_hex(p["rootHash"])


def _integrated_time(e):
    e["integratedTime"] += 1


def _log_index(e):
    e["logIndex"] += 1


def _proof_index(e):
    e["verification"]["inclusionProof"]["logIndex"] += 1


@pytest.mark.parametrize(
    ("tamper", "why"),
    [
        (_set_proof_hash, "inclusion proof does not lead to the root hash"),
        (_root, "inclusion proof does not lead to the root hash"),
        (_proof_index, "inclusion proof does not lead to the root hash"),
        (_set_sig, "signed entry timestamp does not verify"),
        (_integrated_time, "signed entry timestamp does not verify"),
        (_log_index, "signed entry timestamp does not verify"),
        (_note_sig, "tree head is not signed by the pinned Rekor key"),
        (_note_size, "tree head does not match the inclusion proof"),
    ],
)
def test_tampered_real_answer_fails(anchor, tamper, why):
    assert anchor.check_answer(_tamper(tamper), CHECKPOINT) == why


def test_tampered_body_fails_the_uuid_check(anchor):
    answer = copy.deepcopy(ANSWER)
    e = _entry(answer)
    body = bytearray(base64.b64decode(e["body"]))
    body[-2] ^= 1
    e["body"] = base64.b64encode(bytes(body)).decode()
    assert anchor.check_answer(answer, CHECKPOINT) == "entry uuid is not its leaf hash"


def test_real_answer_fails_under_another_log_key(monkeypatch):
    monkeypatch.setattr(RekorAnchor, "_same_entry", staticmethod(lambda logged, sent: True))
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    other = (
        ec.generate_private_key(ec.SECP256R1())
        .public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    anchor = RekorAnchor(generate_signing_key()[1], log_public_pem=other)
    assert anchor.check_answer(copy.deepcopy(ANSWER), CHECKPOINT) == (
        "logID is not the pinned Rekor key"
    )
