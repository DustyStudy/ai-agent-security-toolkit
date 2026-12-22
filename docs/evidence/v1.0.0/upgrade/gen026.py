"""Generate 0.26.0 sample artifacts with the PyPI 0.26.0 wheel. All keys are throwaway TEST keys."""

import json
import os
import shutil
import stat
import sys
from pathlib import Path

import agentsec
from agentsec.gateway.bundle import load_bundle, load_public_key, sign_bundle
from agentsec.gateway.config import load_config, placeholder_key_resolver
from agentsec.middleware.anchor import (
    Anchoring,
    WormDirAnchor,
    generate_signing_key,
    verify_checkpoint,
)
from agentsec.middleware.audit import AuditLogger, FileSink, verify_file
from agentsec.sandbox.policy import Policy

repo, out = Path(sys.argv[1]), Path(sys.argv[2])
if agentsec.__version__ != "0.26.0":
    raise SystemExit(f"run this with agentsec 0.26.0, not {agentsec.__version__}")
report: dict = {"agentsec": agentsec.__version__}
keys = out / "test-keys"
keys.mkdir(parents=True, exist_ok=True)

# Policies: every 0.26.0 policy the repo ships must load.
pol = out / "policies"
pol.mkdir(exist_ok=True)
for name in ["policy.yaml", "claude-code.policy.yaml", "mcp-host.policy.yaml"]:
    shutil.copy(repo / "examples" / name, pol / name)
    Policy.from_yaml(pol / name)
report["policies"] = sorted(p.name for p in pol.iterdir())

# Audit: a keyed chain with one key rotation, signed checkpoints in a WORM dir; plus an unkeyed log.
audit = out / "audit"
if audit.exists():
    shutil.rmtree(audit, onexc=lambda f, x, e: (os.chmod(x, stat.S_IWRITE), f(x)))
audit.mkdir()
k1, k2 = b"k" * 32, b"r" * 32  # TEST keys, deliberately obvious
(keys / "audit-chain-key-1.hex").write_text(k1.hex())
(keys / "audit-chain-key-2.hex").write_text(k2.hex())
priv, pub = generate_signing_key()
(keys / "checkpoint-signing.pem").write_bytes(priv)
(keys / "checkpoint-signing.pub").write_bytes(pub)
anchoring = Anchoring([WormDirAnchor(audit / "anchors")], signing_key=priv, every=5)
log = AuditLogger(
    FileSink(audit / "keyed.jsonl"),
    session_id="s-026",
    chain_key=k1,
    anchoring=anchoring,
    replica_id="replica-a",
)
for i in range(12):
    log.log("tool_call", {"action": "allow"}, tool="search_docs", query=f"q{i}")
log.log("tool_call", {"action": "block"}, tool="shell", cmd="rm -rf /")
log.rotate_key(k2)
for i in range(6):
    log.log("tool_call", {"action": "allow"}, tool="read_file", path=f"/data/{i}.txt")
(audit / "checkpoint-final.json").write_text(json.dumps(log.checkpoint(), indent=2))
plain = AuditLogger(
    FileSink(audit / "unkeyed.jsonl"), session_id="s-026-plain", chain_key=None, anchoring=None
)
for i in range(5):
    plain.log("decision", {"action": "allow"}, tool="search_docs", n=i)
anchors = sorted((audit / "anchors").rglob("*.json"))
cps = [json.loads(p.read_text()) for p in anchors]
report["audit"] = {
    "keyed_records": sum(1 for _ in open(audit / "keyed.jsonl")),
    "anchors": [str(p.relative_to(audit)) for p in anchors],
    "anchors_sig_ok": all(verify_checkpoint(c, pub) for c in cps),
    "verify_keyed": str(verify_file(audit / "keyed.jsonl", checkpoint=cps, keys=[k1, k2])),
    "verify_unkeyed": str(verify_file(audit / "unkeyed.jsonl")),
}

# Gateway configs shipped in examples.
gw = out / "gateway"
gw.mkdir(exist_ok=True)
shutil.copy(repo / "examples" / "policy.yaml", gw / "policy.yaml")
report["gateway"] = {}
for name in ["gateway.yaml", "gateway.container.yaml"]:
    shutil.copy(repo / "examples" / name, gw / name)
    try:
        load_config(gw / name, dlp_key_resolver=placeholder_key_resolver([]))
        report["gateway"][name] = "loads"
    except Exception as e:  # noqa: BLE001 - record, don't stop
        report["gateway"][name] = f"{type(e).__name__}: {e}"

# Signed bundle.
b = out / "bundle"
if b.exists():
    shutil.rmtree(b)
shutil.copytree(repo / "examples" / "bundle", b)
bpriv, bpub = generate_signing_key()
(keys / "bundle-signing.pem").write_bytes(bpriv)
(keys / "bundle-signing.pub").write_bytes(bpub)
sign_bundle(b, bpriv)
pols = load_bundle(b, load_public_key(bpub), resolve_secret=placeholder_key_resolver([]))
report["bundle"] = {
    "revision": pols.revision,
    "expires": str(pols.expires),
    "groups": [g.group for g in pols.groups],
}

(out / "REPORT.json").write_text(json.dumps(report, indent=2, default=str))
print(json.dumps(report, indent=2, default=str))
