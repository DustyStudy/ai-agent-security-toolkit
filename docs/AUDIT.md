# Audit log: keyed chain, signed checkpoints, anchoring, export

Every agentsec component writes JSON-lines audit records through `AuditLogger`. Each record
carries `prev_hash` and `hash`, so editing or deleting a record in the middle breaks the chain.
This page covers what 0.26 adds on top of that chain.

## Threat model in one table

| Attacker can | Unkeyed chain (default, pre-0.26) | Keyed chain | Keyed + anchored signed checkpoints |
|---|---|---|---|
| Edit or delete one record | detected | detected | detected |
| Rewrite the file and recompute every hash | **not detected** | detected (needs the key) | detected |
| Cut off the tail | **not detected** | **not detected** | detected (verify against the latest anchor) |
| Read the key on the agent host, then rewrite | n/a | **not detected** | detected up to the last anchor |

## 1. Keyed chain (HMAC-SHA256)

```bash
agentsec audit-keygen chain /etc/agentsec/chain.key       # 32 random bytes, hex, mode 0600
export AGENTSEC_AUDIT_KEY=file:/etc/agentsec/chain.key
```

```python
from agentsec.middleware.anchor import load_chain_key
logger = AuditLogger(FileSink("audit.jsonl"), chain_key=load_chain_key())
```

Key sources (`AGENTSEC_AUDIT_KEY` or `load_chain_key(spec)`):

- `file:PATH`: hex key in a file only its owner can read (refused if group/other can read it).
- `env:NAME`: hex key in environment variable `NAME`.
- `kms:PATH`: base64 AWS KMS ciphertext (`aws kms generate-data-key --key-id ... --number-of-bytes 32
  --query CiphertextBlob --output text > chain.key.kms`), decrypted with KMS at startup. The host role
  needs only `kms:Decrypt` on that key. Needs `boto3`.

Keyed records add `alg: "hmac-sha256"` and `key_id` (a one-way id of the key, so verifiers pick the
right key after a rotation). The logger refuses to append to a keyed log without its key, or with a
different one, instead of forking or downgrading the chain. Upgrading an existing unkeyed file is
fine: the first keyed record covers the unkeyed prefix through `prev_hash`.

## 2. Verify

```bash
agentsec audit verify audit.jsonl --key file:/etc/agentsec/chain.key \
    --checkpoint latest-anchor.json --pubkey checkpoint.pub --require-keyed
```

| Output / status | Exit | Meaning |
|---|---|---|
| `OK ... (keyed)` | 0 | chain intact and HMAC-verified |
| `OK ... (unkeyed)` | 0 | chain intact, but anyone with write access could have rebuilt it (logs from before 0.26) |
| `TAMPERED (broken)` | 1 | a record was changed, removed, reordered, or an unkeyed record follows keyed ones (downgrade) |
| `TAMPERED (truncated)` | 1 | the log ends before the checkpoint's `seq` |
| `FAIL: checkpoint signature ...` | 1 | `--pubkey` given and the checkpoint is unsigned or forged |
| `FAIL: chain is unkeyed but ...` | 1 | `--require-keyed`, or a keyed checkpoint over a log someone stripped and rebuilt unkeyed |
| `error: ... HMAC-keyed ...; pass --key` | 2 | keyed log, no matching key given |

Repeat `--key` to verify across a key rotation. Library: `verify_file(path, checkpoint=, keys=)`
returns `VerifyResult.status` in `keyed | unkeyed | broken | truncated | key_required`.

## 3. Signed checkpoints and automatic anchoring

```bash
agentsec audit-keygen signing /etc/agentsec/checkpoint.pem   # writes .pem (0600) and .pem.pub
```

```python
from agentsec.middleware.anchor import anchoring_from_env, load_chain_key
logger = AuditLogger(sink, chain_key=load_chain_key(), anchoring=anchoring_from_env())
```

| Variable | Effect |
|---|---|
| `AGENTSEC_AUDIT_SIGNING_KEY` | Ed25519 private key PEM; checkpoints are signed (`sig_alg`, `pub_id`, `sig`) |
| `AGENTSEC_AUDIT_ANCHOR_S3` | `bucket` or `bucket/prefix/`: S3 Object Lock, `COMPLIANCE` mode, 400 days |
| `AGENTSEC_AUDIT_ANCHOR_DIR` | local WORM directory: each checkpoint written once (`O_EXCL`), read-only |
| `AGENTSEC_AUDIT_ANCHOR_REKOR` | Sigstore Rekor URL (e.g. `https://rekor.sigstore.dev`); needs the signing key |
| `AGENTSEC_AUDIT_ANCHOR_EVERY` | anchor every N records (default 1000) |
| `AGENTSEC_AUDIT_ANCHOR_INTERVAL_S` | or every N seconds (default 300), whichever comes first |

Anchors are stored as `<replica_id>/<seq:012d>.json`. A checkpoint holds `seq`, `hash`, `replica_id`,
`key_id`, `ts` and the signature: no record content, so the public Rekor log sees nothing sensitive.
A failed anchor is logged at ERROR and counted (`Anchoring.failures`); the record is already written
and the agent is not interrupted. Call `logger.anchoring.anchor(logger)` at shutdown to anchor the tail.

**S3:** create the bucket with Object Lock enabled. Give the agent role only `s3:PutObject` and
`s3:PutObjectRetention` on the prefix: no delete, no `s3:BypassGovernanceRetention`.
**WORM dir:** point it at storage the agent's own account cannot change (SnapLock/WORM mount,
another user's sticky directory, an off-host sync). File permissions on the agent's own disk only
stop accidents.

To check a log, fetch the **newest** anchor for that replica and pass it with `--checkpoint` and
`--pubkey`. A signature proves who made a checkpoint, not that it is the latest: an older checkpoint
replayed would hide a cut tail. So take it straight from the anchor store (highest `seq` under
`<replica_id>/`), and compare the printed `anchored through seq N (ts)` line with what the store holds.
S3 anchors are written with `If-None-Match: *`, so a key is never replaced by a newer version.
Enforce that with a bucket policy that denies `s3:PutObject` unless `s3:if-none-match` is `*`.

## 4. Multiple replicas

Each replica writes its own chain to its own file. Set `AGENTSEC_REPLICA_ID` (Helm: the pod name);
every record and checkpoint then carries `replica_id`. Verify one replica file at a time against that
replica's latest anchor. Never point two processes at one file: the chain forks.

## 5. Record fields (0.26)

Optional top-level fields, covered by the hash: `reason_code`, `action` (`allow|log|ask|block`), `risk`
(0..1), `would_block` (monitor mode), `remediation`, `agent_id`, `replica_id` (must match
`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`). `Outcome.to_dict()` from `agentsec.types` can be passed as is. Pass them as the second positional
argument so no `data` key can set them: `logger.log("tool_decision", {"action": "block",
"reason_code": "tool.undeclared", "risk": 0.92}, tool=name)`. `agent_id`/`replica_id` default to the
logger's. Older records without them still verify.

## 6. Export: OCSF and OpenTelemetry

- **OCSF** (Security Lake, Splunk, Sentinel, Elastic): `SyslogSink(format="ocsf")`,
  `HttpSink(format="ocsf")`, or `agentsec audit-export audit.jsonl --key ...` (verifies first, then
  prints OCSF JSON lines). Records map to OCSF 1.5 API Activity (6003) with the security-control
  profile: `action_id`/`disposition_id` from the decision, `policy.uid` = `reason_code`,
  `risk_score` = risk × 100, chain fields in `metadata.uid` and `unmapped`.
- **OpenTelemetry GenAI**: `TeeSink(FileSink(...), BackgroundSink(OtelSink()))`. Tool events become
  `execute_tool {gen_ai.tool.name}` spans with `gen_ai.operation.name`, `gen_ai.tool.name`,
  `gen_ai.tool.call.id`, `gen_ai.agent.id`, `gen_ai.conversation.id`; decisions go in `agentsec.*`
  attributes; a block sets span status ERROR. Only ids, names and decision scalars are exported,
  never prompt, output or argument content. Needs `opentelemetry-api` plus your SDK/exporter.
