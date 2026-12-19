# Audit log: keyed chain, signed checkpoints, anchoring, export

Every agentsec component writes JSON-lines audit records through `AuditLogger`. Each record
carries `prev_hash` and `hash`, so editing or deleting a record in the middle breaks the chain.
This page covers what 0.26 adds on top of that chain.

## Threat model in one table

| Attacker can | Unkeyed chain (default, pre-0.26) | Keyed chain | Keyed + anchored signed checkpoints |
|---|---|---|---|
| Edit or delete one record | detected | detected | detected |
| Rewrite the file and recompute every hash | **not detected** | detected (needs the key) | detected |
| Cut off the tail | **not detected** | **not detected** | detected (verify against every anchor of the replica) |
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
different one, instead of forking or downgrading the chain. It also refuses to key an existing
unkeyed file: when you set the key, move the old file aside (verify it without `--key`) and start a
new one. Keying a file in place would let anyone with write access rewrite its unkeyed history before
the next start and have the keyed records vouch for it.

## 2. Verify

```bash
agentsec audit verify audit.jsonl --key file:/etc/agentsec/chain.key \
    --checkpoint anchors/pod-7/ --pubkey checkpoint.pub --require-keyed
```

| Output / status | Exit | Meaning |
|---|---|---|
| `OK ... (keyed)` | 0 | chain intact and HMAC-verified |
| `OK ... (unkeyed)` | 0 | chain intact, but anyone with write access could have rebuilt it (logs from before 0.26) |
| `TAMPERED (broken)` | 1 | a record was changed, removed, reordered, or an unkeyed record follows keyed ones (downgrade) |
| `TAMPERED (truncated)` | 1 | the log ends before the checkpoint's `seq` |
| `FAIL: checkpoint signature ...` | 1 | `--pubkey` given and the checkpoint is unsigned or forged |
| `TAMPERED (unkeyed)` | 1 | an unkeyed record where a keyed log is required: `--key` given (or `AGENTSEC_AUDIT_KEY` set), `--require-keyed`, or a keyed checkpoint; someone without the key stripped and rebuilt the chain |
| `error: ... HMAC-keyed ...; pass --key` | 2 | keyed log, no matching key given |

Repeat `--key` to verify across a key rotation. A chain key, given or from `AGENTSEC_AUDIT_KEY`,
means the log must be keyed: to verify an old unkeyed log, run with `AGENTSEC_AUDIT_KEY=` and no `--key`. Library: `verify_file(path, checkpoint=, keys=)`
returns `VerifyResult.status` in `keyed | unkeyed | broken | truncated | key_required`
(`require_keyed=` defaults to true when `keys` are given; `checkpoint=` takes one checkpoint or a list,
all of which must match).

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
Every component that writes an audit file (gateway, Claude Code hook, LiteLLM guardrail, PDP) picks up
`AGENTSEC_AUDIT_KEY` and these variables: an `AuditLogger` on a file reads them unless given
`chain_key=`/`anchoring=` (None opts out). The cadence is counted per process and file. The Claude
Code hook runs one process per tool call, so set `AGENTSEC_AUDIT_ANCHOR_EVERY=1` there.

**S3:** create the bucket with Object Lock enabled. Give the agent role only `s3:PutObject` and
`s3:PutObjectRetention` on the prefix: no delete, no `s3:BypassGovernanceRetention`.
**WORM dir:** point it at storage the agent's own account cannot change: a SnapLock/WORM mount, or
a directory synced off-host as soon as a file appears. The anchor files are owned by the agent's
account, so file permissions, a read-only mode or another user's sticky directory do not stop it
from deleting them: they only stop accidents.

To check a log, copy every anchor of that replica (`<prefix>/<replica_id>/`, e.g. `aws s3 sync`)
and pass the directory with `--checkpoint` and `--pubkey`: every anchor must be signed and match the
log. Checking only the newest is not enough: a signature proves who made a checkpoint, not that it
is the latest, and after someone cuts or deletes the log the logger starts again and anchors the new
chain, so only the older anchors still disagree with it. A single `--checkpoint` file is still
accepted. One replica's anchors belong to one log file: when you start a new file, give it a new
`AGENTSEC_REPLICA_ID` or anchor prefix.
S3 anchors are written with `If-None-Match: *`, so a key is never replaced by a newer version.
Enforce that with a bucket policy that denies `s3:PutObject` unless `s3:if-none-match` is `*`.

## 4. Multiple replicas

Each replica writes its own chain to its own file. Set `AGENTSEC_REPLICA_ID` (Helm: the pod name);
every record and checkpoint then carries `replica_id`. Verify one replica file at a time against that
replica's anchor directory. Never point two processes at one file: the chain forks.

## 5. Record fields (0.26)

Optional top-level fields, covered by the hash: `reason_code`, `action` (`allow|log|ask|block`), `risk`
(0..1), `would_block` (monitor mode), `remediation`, `agent_id`, `replica_id` (must match
`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`). `Outcome.to_dict()` from `agentsec.types` can be passed as is. Pass them as the second positional
argument so no `data` key can set them: `logger.log("tool_decision", {"action": "block",
"reason_code": "tool.undeclared", "risk": 0.92}, tool=name)`. `agent_id`/`replica_id` default to the
logger's. Older records without them still verify.

## 6. Export: OCSF and OpenTelemetry

- **OCSF** (Security Lake, Splunk, Sentinel, Elastic): `SyslogSink(format="ocsf")`,
  `HttpSink(format="ocsf")`, or `agentsec audit-export audit.jsonl --key ... --checkpoint anchors/pod-7/`
  (verifies as `audit verify` does, with the same options, printing each record as OCSF JSON once it
  has passed; exit 1 if the log fails). Records map to OCSF 1.5 API Activity (6003) with the security-control
  profile: `action_id`/`disposition_id` from the decision, `policy.uid` = `reason_code`,
  `risk_score` = risk × 100, chain fields in `metadata.uid` and `unmapped`.
- **OpenTelemetry GenAI**: `TeeSink(FileSink(...), BackgroundSink(OtelSink()))`. Tool events become
  `execute_tool {gen_ai.tool.name}` spans with `gen_ai.operation.name`, `gen_ai.tool.name`,
  `gen_ai.tool.call.id`, `gen_ai.agent.id`, `gen_ai.conversation.id`; decisions go in `agentsec.*`
  attributes; a block sets span status ERROR. Only ids, names and decision scalars are exported,
  never prompt, output or argument content. Needs `opentelemetry-api` plus your SDK/exporter.
