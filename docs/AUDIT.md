# Audit log: keyed chain, signed checkpoints, anchoring, export

Every agentsec component writes JSON-lines audit records through `AuditLogger`. Each record
carries `prev_hash` and `hash`, so editing or deleting a record in the middle breaks the chain.
This page covers what 0.26 adds on top of that chain. For the NIST SP 800-53 AU controls, see the
[AU mapping](threat-model/nist-800-53-au.md).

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
# 1.0 keys by default: with AGENTSEC_AUDIT_KEY unset this is the first-run key (0.26: unkeyed).
logger = AuditLogger(FileSink("audit.jsonl"), chain_key=load_chain_key())
```

With `AGENTSEC_AUDIT_KEY` unset, `load_chain_key()` returns the first-run default key, the same one a
logger uses when `chain_key` is left out. Only `AGENTSEC_AUDIT_KEY=none` (or `chain_key=None`) runs
unkeyed.

**Upgrading from 0.26:** this line gave an unkeyed log in 0.26. On 1.0 it refuses to append to that
log (`ValueError` at start-up, naming the file). Move the old log aside, with any `.seg-*` files of it
([3b](#3b-size-limits-rotation-and-a-full-disk)), to start a keyed one, and verify the old one with `agentsec audit verify --allow-unkeyed`; or set `AGENTSEC_AUDIT_KEY=none`
to keep logging unkeyed.

Key sources (`AGENTSEC_AUDIT_KEY` or `load_chain_key(spec)`):

- `file:PATH`: hex key in a file only its owner can read (refused if group/other can read it).
- `env:NAME`: hex key in environment variable `NAME`.
- `kms:PATH`: base64 AWS KMS ciphertext (`aws kms generate-data-key --key-id ... --number-of-bytes 32
  --encryption-context agentsec:purpose=audit-chain --query CiphertextBlob --output text > chain.key.kms`),
  decrypted with KMS at startup under that same encryption context. One made without the context still
  loads, with a `DeprecationWarning`, until 2.0 ([KEYS.md](KEYS.md)). The host role
  needs only `kms:Decrypt` on that key. Needs `boto3`, which the gateway image does not have.

Keyed records add `alg: "hmac-sha256"` and `key_id` (a one-way id of the key, so verifiers pick the
right key after a rotation). The logger refuses to append to a keyed log without its key, or with a
different one, instead of forking or downgrading the chain. It also refuses to key an existing
unkeyed file: when you set the key, move the old file and its `.seg-*` files aside (verify them without `--key`) and start a
new one. Keying a file in place would let anyone with write access rewrite its unkeyed history before
the next start and have the keyed records vouch for it.

### 1a. Rotating the chain key

A keyed log changes key only through a signed rotation record:

```bash
# agent stopped (one writer per file)
agentsec audit-rotate audit.jsonl --key file:/etc/agentsec/chain.key --new-key file:/etc/agentsec/chain2.key
# then point AGENTSEC_AUDIT_KEY at the new key and start the agent
```

or `logger.rotate_key(new_key)` in a running process (every logger on that file follows).
`audit-rotate` first verifies the whole log (repeat `--key` with the keys from earlier rotations),
anchors the rotation as the agent would (`AGENTSEC_AUDIT_ANCHOR_*`), and exits 1 if the log does not
verify or the anchor fails. With no anchoring variables set it refuses (exit 1) and writes nothing,
unless you pass `--no-anchor`. The
`audit_key_rotation` record is written under the new key and carries `rotation: {from, to, sig}`,
where `sig` is the old key's HMAC over the new `key_id`, the record's `seq` and its `prev_hash`.
Rotation needs the old key: the logger holds only a key that verified the log's last record. Verify
across it with both keys (`--key old --key new`); with the new key alone the old records fail as
`unknown_key`. A `key_id` change anywhere else fails as `broken`. With anchoring on, the rotation is
anchored at once: until a checkpoint past it exists, whoever holds the old key (the usual reason to
rotate) can cut the log at the rotation and go on under the old key, which only an anchor reveals.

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
| `TAMPERED (unknown_key)` | 1 | a key was given, but a record's `key_id` matches none of them: a forged or foreign record (or you left out a key from before a rotation) |
| `error: ... HMAC-keyed ...; pass --key` | 2 | keyed log and no key given at all |
| `error: ... --start-seq ...` | 2 | `--start-seq` without `--pubkey` or without a checkpoint at or after it ([3b](#3b-size-limits-rotation-and-a-full-disk)) |
| `FAIL: no records to verify ...` | 2 | the log is empty, as an emptied one would be; `--allow-empty` (`audit verify` and `audit summary`) exits 0 instead |

`agentsec audit summary` and `agentsec audit-export` take the same `--key`, `--checkpoint`,
`--pubkey`, `--require-keyed` and `--start-seq` and exit with the same codes, except that `audit-export` has no empty-log
check: it prints nothing and exits 0 on a log with no records, unless a checkpoint shows the log was
cut; summary prints nothing for a log that
fails them. Repeat `--key` to verify across a key rotation (section 1a). A chain key, given or from `AGENTSEC_AUDIT_KEY`,
means the log must be keyed: to verify an old unkeyed log, run with `AGENTSEC_AUDIT_KEY=`, no `--key` and `--allow-unkeyed`. A `--key` that names no key (empty, from an unset variable in a script, or `none`) is an error (exit 2), and so is an empty `--checkpoint` or `--pubkey`. Library: `verify_file(path, checkpoint=, keys=)`
returns `VerifyResult.status` in `keyed | unkeyed | broken | truncated | unknown_key | key_required |
checkpoint_required` (the last only with `start_seq=`)
(`require_keyed=` defaults to true when `keys` are given; `checkpoint=` takes one checkpoint or a list,
all of which must match).

## 3. Signed checkpoints and automatic anchoring

Checkpoints carry a key id (`kid`). Rotating the signing key, a KMS-wrapped key and encrypted PEM files are in [KEYS.md](KEYS.md).

```bash
agentsec audit-keygen signing /etc/agentsec/checkpoint.pem   # writes .pem (0600) and .pem.pub; neither may exist
```

```python
from agentsec.middleware.anchor import anchoring_from_env, load_chain_key
# Keyed by default in 1.0 (see the upgrade note above for a 0.26 unkeyed log).
logger = AuditLogger(sink, chain_key=load_chain_key(), anchoring=anchoring_from_env())
```

| Variable | Effect |
|---|---|
| `AGENTSEC_AUDIT_SIGNING_KEY` | Ed25519 private key PEM; checkpoints are signed (`sig_alg`, `pub_id`, `sig`) |
| `AGENTSEC_AUDIT_ANCHOR_S3` | `bucket` or `bucket/prefix/`: S3 Object Lock, `COMPLIANCE` mode. Needs `boto3`, which the gateway image does not have |
| `AGENTSEC_AUDIT_ANCHOR_S3_RETAIN_DAYS` | days each S3 checkpoint is locked: 1 to 36500, default 400. With a bucket set, anything else stops the start; without one it is not read. [Checkpoints only](#3a-retention-who-keeps-what), not the log |
| `AGENTSEC_AUDIT_ANCHOR_DIR` | local WORM directory: each checkpoint written once (`O_EXCL`), read-only |
| `AGENTSEC_AUDIT_ANCHOR_REKOR` | Sigstore Rekor URL (e.g. `https://rekor.sigstore.dev`); needs the signing key and `AGENTSEC_AUDIT_ANCHOR_REKOR_PUBKEY` |
| `AGENTSEC_AUDIT_ANCHOR_REKOR_PUBKEY` | path to the Rekor instance's public key PEM, pinned (public instance: `GET /api/v1/log/publicKey`, checked out of band) |
| `AGENTSEC_AUDIT_ANCHOR_EVERY` | anchor every N records (default 1000) |
| `AGENTSEC_AUDIT_ANCHOR_INTERVAL_S` | or every N seconds (default 300), whichever comes first |
| `AGENTSEC_AUDIT_ANCHOR` | `none` (lower case): accept a log with no anchor. It only silences the `NOT ANCHORED` start-up warning: it does not turn off anchors set above, and with none set `audit-rotate` still needs `--no-anchor` |

Anchors are stored as `<replica_id>/<seq:012d>.json`. A checkpoint holds `seq`, `hash`, `replica_id`,
`key_id`, `ts` and the signature: no record content, so the public Rekor log sees nothing sensitive.
A failed anchor is logged at ERROR and counted (`Anchoring.failures`); the record is already written
and the agent is not interrupted. `Anchoring.failing`, `Anchoring.unanchored_s` (how long records have
waited for the anchor furthest behind) and `Anchoring.uncovered_s` (how long they have waited for any
checkpoint that `audit verify` can use, so Rekor does not count) hold the state. The gateway shows it in `/metrics` and `/readyz` and writes an `audit_anchor_failed` record
([GATEWAY.md](GATEWAY.md#metrics-and-readiness)); the PDP counts it in
`agentsec_audit_anchor_failures_total`. Anchors are tried at the same time, each on a thread of its
own. One that has not answered after 60 seconds counts as failed (`TimeoutError`) and is not tried again
until that call returns. After a failure the next try comes with the first record after `INTERVAL_S` or 60
seconds, whichever is less (the gateway's probes also start it without a record), or after `EVERY` more
records if that is sooner, and goes only to the anchors that lack the checkpoint. A block is anchored at
once on the anchors that work, not on one that failed. While no anchor that stores checkpoints works,
blocks wait and an ERROR says so: one background thread tries again every `INTERVAL_S` or 60 seconds,
whichever is less, until they are anchored, also when no record or probe follows. That thread does not
keep the process alive: a process that ends during the outage leaves them unanchored, unless the
shutdown call below reaches an anchor. It also ends once no logger on that file is left in the process
(the PDP keeps the chain between requests, and loggers made with `bind()` share the first one's): if
you make a logger per call, keep one alive.

Which calls wait for an upload:

- Never one on an event loop. A due anchor, a retry or a block logged there is handed to another thread,
  so a slow store cannot stall an async server. The process still finishes that upload when it exits.
- In the gateway no request waits for a due anchor or a retry. Elsewhere the call whose record starts one
  waits for it, also when that record is a block.
- A block logged on another thread waits until the anchors that work have a checkpoint that covers it:
  the put already running, if any, and the next one, which all blocks that wait by then share.
- A put to S3 that cannot be reached usually takes about 16 seconds (two attempts, 3 s to connect and 5 s
  to answer), but it can take longer, for example when the name has several addresses. Rekor usually
  takes up to 10 seconds. No call waits more than 60 seconds for one put, whatever the cause: it then
  counts as failed, and no other call waits for it while it hangs.

Call `logger.anchoring.anchor(logger, wait=True)` at shutdown to anchor the tail. Without `wait=True` it
skips when an upload is running, and the records logged during that upload stay unanchored. It waits
for the uploads, so call it after the event loop has ended, or with `asyncio.to_thread`. The gateway
does the same, first on the anchors that work, and gives up after 10 seconds (less if
`limits.shutdown_timeout_s` is).
Every component that writes an audit file (gateway, Claude Code hook, LiteLLM guardrail, PDP) picks up
`AGENTSEC_AUDIT_KEY` and these variables: an `AuditLogger` on a file reads them unless given
`chain_key=`/`anchoring=` (None opts out). The cadence is counted per process and file; a new
process (the Claude Code hook runs one per tool call) picks it up from the log: it anchors at each
multiple of `EVERY` records and on the first record of each new `INTERVAL_S` window of wall-clock time.
The records after the last anchor stay unanchored until the next one; the hook has no shutdown, so
set `AGENTSEC_AUDIT_ANCHOR_EVERY=1` there to anchor every call.
Rekor keeps only a hash of each checkpoint, so Rekor needs S3 or a directory beside it (startup fails
otherwise): `audit verify --checkpoint` reads the checkpoints those keep.

**S3:** create the bucket with Object Lock enabled. Give the agent role only `s3:PutObject` and
`s3:PutObjectRetention` on the prefix: no delete, no `s3:BypassGovernanceRetention`.
Set `AWS_USE_FIPS_ENDPOINT=true` to require FIPS endpoints for S3 and KMS, also in GovCloud: the
start is refused if boto3 would call another one. What that does and does not cover is in
[KEYS.md](KEYS.md#fips-endpoints).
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
A Rekor answer counts only when it proves the entry was logged: the returned body is the submitted
`rekord` (with its data as a SHA-256), the signed entry timestamp verifies under the pinned key, the
inclusion proof leads to the root of a tree head signed by that key, and the tree size and root agree.
Anything else (including a bare 2xx) fails the anchor, which is logged and counted like any failure.

### 3a. Retention: who keeps what

agentsec writes the log, can [split it into files](#3b-size-limits-rotation-and-a-full-disk) and locks the checkpoints. It does not keep, ship or delete the log.

| What | Who keeps it | For how long |
|---|---|---|
| The audit log (JSONL files) | You, the deployer: ship it to storage you control, such as an S3 bucket with Object Lock and a lifecycle rule | Your record retention policy (NIST SP 800-53 AU-11). agentsec has no setting for it |
| The S3 checkpoints | S3 Object Lock, set per checkpoint by agentsec | `AGENTSEC_AUDIT_ANCHOR_S3_RETAIN_DAYS` days from the write, default 400 |
| Chain keys and the checkpoint public keys, retired ones too | You | At least as long as the logs they verify |

- The default of 400 days is a product default, not a compliance value. Set it to at least as long as you keep the log: without its checkpoints a log can still be checked for edits, but not for a cut tail or for a rebuild by someone who holds the chain key.
- `COMPLIANCE` mode cannot be shortened or removed later, by root either, and the bucket cannot be emptied until every lock ends. Try a short value first.
- A new value applies to checkpoints written after the restart. The ones already in the bucket keep their date.
- Object Lock only stops deletion. After the date passes nothing is deleted until a lifecycle rule or a person does it.

### 3b. Size limits, rotation and a full disk

Limits are off by default: one file, which grows until its disk is full (NIST SP 800-53 AU-4, AU-5).

| Variable | Gateway config | Effect |
|---|---|---|
| `AGENTSEC_AUDIT_MAX_BYTES` | `audit.max_bytes` | A file that would pass this size is closed and a new one started. 256 MiB (`268435456`) is a good first value |
| `AGENTSEC_AUDIT_MAX_TOTAL_BYTES` | `audit.max_total_bytes` | A record that would take the file and its closed segments past this size is refused. Set it to what the volume can spare |

Both are whole numbers of bytes, 65536 or more. Anything else stops the start. The gateway's config wins over the variables, which apply to every component that writes an audit file. They are per audit file: LiteLLM writes one per worker process, so divide the volume by the number of workers and clear out the files of workers that are gone.

**Rotation.** The full `audit.jsonl` is renamed to `audit.jsonl.seg-<seq of its last record>`, for example `audit.jsonl.seg-000000041873`, and the same chain goes on in a new `audit.jsonl`. `seq` and `prev_hash` run on, so nothing in the record format changes and an old log needs no conversion. `audit verify`, `audit summary`, `audit-export`, `policy-learn` and `replay` read the segments with the file you name. No record is split between files, and one larger than the limit gets a file of its own.

- agentsec never deletes or overwrites a segment, and refuses the record if the name is taken. A symlinked log keeps its link: the file it points to is the one renamed.
- After a crash between the rename and the next record, the logger goes on from the newest segment. If that one is damaged it refuses to start.
- On Windows a file that is open elsewhere, for example by `audit verify` or a SIEM feed that is catching up, cannot be renamed. The logger then keeps appending up to twice the limit and retries each second. After that it refuses records until the file is free.
- New files get the mode the logger gives any audit file (0600 in the gateway, 0640 elsewhere). A `chmod` you made on the old one does not carry over.
- To start a new log, move `audit.jsonl` and every `audit.jsonl.seg-*` away together. With only the first gone, the logger goes on from the newest segment.
- With a total limit the logger must be able to list the log's folder. While it cannot, every record is refused.
- `audit.cef_file` is a copy and has no limit: rotate it with your own tools.

**What happens as room runs out**, in this order:

| When | What happens |
|---|---|
| Under 128 MiB free on the log's disk, or 80% of the total limit used | One warning in the `agentsec.audit` log, and the metric `agentsec_gateway_audit_storage_low` (gateway) or `agentsec_audit_storage_low` (PDP) goes to 1. LiteLLM has the log line only. Nothing is refused yet |
| Under 16 MiB free (a fixed reserve), or under 64 KiB left of the total limit (a tenth of it, for one under 640 KiB) | The gateway's `/readyz` answers 503 `audit_unwritable` and LiteLLM does not start. Records that still fit are written |
| The record does not fit | The write raises and what reached the file is cut off again. The caller fails closed: the gateway answers 503, the hook blocks, the PDP answers 500, which its clients treat as a deny (403 on the Envoy path) |

The disk is looked at every 10 seconds while records are written, or sooner when 16 MiB were written since. A scrape or `/readyz` probe of the gateway looks at once. The PDP's gauge changes only when a record is written.

- **LiteLLM in monitor mode lets a request through when its record cannot be written.** Monitor mode never blocks, so that traffic is missing from the log. Use enforce mode where every request must be recorded.
- **A total limit turns a flood into an outage.** Anyone who can cause records can use the limit up, and then every request is refused until you archive. Without it the same flood fills the disk instead. Rate limits (`limits.requests_per_min`) and the early warning are what buys time.

**Archiving.** Move the oldest segments away, oldest first, and the logger goes on within one record: no restart. agentsec does not check that a segment is still needed. Archive `audit.jsonl.seg-N` only when all of these hold:

- **Every SIEM feed is past it** (gateway: `cef_file`, `audit.siem`, plugin sinks). The `seq` in each `audit.jsonl.*.cursor` beside the log is `N` or more. If not, the feed never sends the rest of that segment: it logs an error, counts the records in `agentsec_gateway_siem_dropped_records_total` and goes on. Ignore the cursor of a feed you removed or changed.
- **A signed checkpoint after `N` is stored**, so that `--start-seq N+1` (below) can verify what is left.
- **It is not the newest segment.** After a crash that one may be all the next start has to continue the chain from.

**At the total limit** a running gateway refuses requests but its feeds go on draining. A gateway that is restarted there does not start, because its first record does not fit, so its feeds do not drain either. Do not archive what they still need: raise `audit.max_total_bytes` (make sure the disk has the room), start the gateway, wait until `agentsec_gateway_siem_backlog_records` is 0, archive, and set the limit back.

To verify later, put every segment back beside the file, or check only what is left:

```bash
agentsec audit verify audit.jsonl --key file:/etc/agentsec/chain.key --start-seq 41874 \
    --checkpoint anchors/pod-7/ --pubkey checkpoint.pub
```

`--start-seq N` says that the records before `N` were archived. The log must begin exactly at `N`, and at least one signed checkpoint at or after `N` must match, because the first record left cannot prove what came before it. The result says so: `NOT CHECKED: records 0 to 41873`. `audit summary` and `audit-export` take the same option under the same conditions, print that line on stderr and cover only the records left; without it they fail like `audit verify` once a segment is archived, so add it to scheduled exports. `audit-rotate` has no such option, since it verifies the whole log: put the segments back first, or use `logger.rotate_key()`.

What the verifier says when files are missing:

| Missing | Result |
|---|---|
| A segment in the middle, or the newest one | exit 1, `sequence gap` |
| The oldest segment | exit 1, `the log begins at seq N: an earlier segment is missing` (or use `--start-seq N`) |
| `audit.jsonl` itself | exit 2, no such file |
| `audit.jsonl`, replaced by a hard link to a segment | exit 1, `sequence gap` |
| `audit.jsonl` and the newest segment, with the one before renamed to `audit.jsonl` | **passes without checkpoints**: it is a cut tail. With them: exit 1, `truncated` |

## 4. Multiple replicas

Each replica writes its own chain to its own file. Set `AGENTSEC_REPLICA_ID` (Helm: the pod name);
every record and checkpoint then carries `replica_id`. Verify one replica file at a time against that
replica's anchor directory. Never point two processes at one file: the chain forks.
`agentsec serve` (the gateway), `pdp serve`, `pdp clear-session --audit` and `audit-rotate` refuse
(exit 2) a file that another of them is writing, by a lock on `<file>.lock`, so the file's folder must be
writable. The lock file is private to the log's owner: run these commands as that account or as root. The
LiteLLM plugin, the Claude Code hook and your own `FileSink` take no such lock: stop them before
`audit-rotate`.

## 5. Record fields (0.26)

Optional top-level fields, covered by the hash: `reason_code`, `action` (`allow|log|ask|block`), `risk`
(0..1), `would_block` (monitor mode), `remediation`, `agent_id`, `replica_id` (must match
`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`). `Outcome.to_dict()` from `agentsec.types` can be passed as is. Pass them as the second positional
argument so no `data` key can set them: `logger.log("tool_decision", {"action": "block",
"reason_code": "tool.undeclared", "risk": 0.92}, tool=name)`. `agent_id`/`replica_id` default to the
logger's. Older records without them still verify. `reason_code`, `remediation` and `agent_id` are
redacted like `data` values (built-in rules, custom detectors, emails, named values such as
`--password x`; a non-string value is cleaned as a structure first) and cut at 512 characters with the
full text's SHA-256 appended. `replica_id` passed per record must match the same pattern.

**Long-field digests are unkeyed.** A string field longer than `max_field_chars` (or than the preview
when `log_content` is off) is replaced by `{truncated, sha256, length}`, and a long top-level field or
key gets a `sha256:` suffix. That `sha256` is a plain, unkeyed SHA-256 of the text *after* redaction
(raw text only if redaction is off), so SIEM queries and verifiers can match it without a key. It is
not a secret-safe fingerprint of short values: short fields are shown (redacted), never hashed, so this
digest only ever covers long text. Retrieval records (`litellm_retrieval`) likewise carry a plain
`sha256` per chunk: it is the chunk's provenance id, the same digest the index stores, so a row can be
matched to an indexed chunk.

**A preview can be shorter than its limit.** Text over 4,096 characters longer than its limit is cut
before it is redacted. If its end may be the start of a secret the cut split, the preview stops where
that secret starts. Some ordinary text reads the same way and loses the rest of its preview: over 2,048
characters in one unbroken run of token characters (a large base64 blob), or the same length with no
blank, slash or closing quote after a `scheme://host:port` (a comma-joined broker list, a long query
string). A quoted value under a credential name (over several lines, a CSV cell, a cookie) that is
still open at the cut ends the preview too, and so does a heredoc under one (`client_secret = <<EOT`,
`read -r client_secret <<EOT`), also as HTML (`&lt;&lt;EOT`) or a percent-encoded form writes it. There is no preview if so many
heredocs of up to 256 lines under credential names are open at the cut that a rule could not read each
to its end within 256 lines. A placeholder under such a name (`password: <<redacted>>`) reads as a
heredoc. `sha256` and `length` are not affected. Not covered: a value longer than that, with blanks in
it, whose name comes only after it (`"value": "...", "name": "DB_PASSWORD"`), as the cut drops the
name; and what the redaction rules do not read in a text that is not cut either: a quoted value past
its first 16 further lines (table cells apart) and, in a heredoc of over 256 lines, all but the first
16.

**One record has a redaction budget.** Redacting a record is charged 1,048,576 characters at most: its
text, plus 32 for each list item or object entry, about 400 for each new label checked (some 2,300
distinct keys use it up), 32 for each word that may be a label (`key`, `auth`, `token`) each time the
text is read, and more for text with string escapes or non-ASCII characters. Past that a value is
`[TRUNCATED:record_cap]`, and one marker stands for the rest of its list or object (for all of a list of
strings too long to read as one command line). Field names and short values such as the verdict,
action, reason code and call id are read first, then the tool name and the deny reasons, so a large
argument cannot blank them.

**A write that fails is undone.** When a record cannot be written or synced (a full disk, an I/O error)
the call raises and what reached the file is cut off again, so the chain goes on once there is room. If
it cannot be cut off (an append-only file, say), later writes are refused until it can, and the
gateway's `/readyz` answers 503 `audit_unwritable` meanwhile. The warnings before it comes to that are in
[3b](#3b-size-limits-rotation-and-a-full-disk).

### 5a. Value fingerprints in violation details

Output-validator violation messages never quote the answer: a JSON schema violation names the schema
path and keyword (`properties/action/enum: fails 'enum'`), and an exfil, egress-allowlist or blocklist
violation names only what was found (`external image URL`). To let you correlate repeats without
storing the value, `Violation.detail` can carry a fingerprint:

- `value_hmac` (`JsonSchemaValidator`): of the failing JSON value, serialised as
  `json.dumps(value, sort_keys=True, ensure_ascii=False)`, so a string includes its quotes.
- `host_hmac` (`ExfilLinkValidator`, `EgressAllowlistValidator`, `BlocklistLinkValidator`): of the
  flagged URL's host as written in the URL.
- `url_hmac` (`egress_blocked` records): of the whole listed URL, as it appears in the answer
  (`source: "model_text"`) or as the tool's URL argument (`source: "tool_call"`, keyed with the
  `ToolGuard`'s `dlp=` policy). It replaces the earlier unkeyed `url_sha256`.
- `tool_request` records, and the `tool_decision` of a malformed call whose arguments are an object, log each `type: url` argument as `url_hmac:<16 hex>` (the same value),
  or as `[url withheld]` without a key, in place of the earlier `sha256:<64 hex>`.
  Arguments that are not an object, or a URL argument that is a list, an object or bytes, are always withheld.
  For a tool without URL arguments, text sent in place of an object is logged in a list (`["text"]`).
- In an argument the policy does not declare (another spelling of the name, an extra argument, a tool that is
  not in the policy), each `scheme://host/path` is logged as `scheme://host/[url withheld]`, after secret
  redaction: in text, lists, objects and names. It is `scheme:///[url withheld]` when the host is not plain
  (userinfo, `h;user=x`), and `https:///[url withheld]` for the whole value of an argument whose name is that of
  a declared URL argument in another letter case (`URL` for `url`). A deny reason or a `dlp_match` location that
  quotes such a name ends at the cut. A logger of your own (not an `AuditLogger`) gets
  `https:///[url withheld]` for any text that holds more than the URL, as it may hash long text by its length.
  - The host stays, unhashed: `policy-learn` proposes `hosts` from it.
  - A URL ends at a blank, a double quote or an angle bracket; what follows is logged. The host of a second URL
    joined to the first without one of these (`https://a/x,https://b/y`) is not shown.
  - These stay in the log: a URL without a literal `scheme://` (`host.example/path`, `https:/host/path`), an
    encoded one (`https%3A%2F%2F`, `https:\/\/`), a look-alike argument name without a URL in it, and a URL in
    an argument declared as another type than `url`. A deny reason also quotes the host it refused, a malformed
    one (`h;user=x`) included.
    So does the rest of a URL whose start was redacted as a secret (`--password https://host/a;b` keeps `;b`).
    Declare an argument `type: url` to keep it out of `tool_request`; DLP and secret redaction apply to all.
  - `policy-learn` is not warned of an attack pattern in a withheld path: it can propose the host of such a
    call. Review its proposal before use. `policy-replay` does not see userinfo, and can miss
    the scheme (`file:`), so it can count a call that was blocked for one of them as allowed.

Each is the first 16 hex characters of HMAC-SHA256 under a key derived from `dlp.fingerprint_key`:
`HMAC-SHA256(fingerprint_key, "agentsec-redact-v1")`. The separate label means they never equal the DLP
match fingerprint (`hmac-sha256:...`) of the same value. They are keyed because a plain hash of a
low-entropy value (an enum member, a short code, a domain) is reversed by trying a list of candidates.

The trade-off: they appear only when `dlp.fingerprint_key` is set (`OutputGuard.default(dlp=...)`, the
gateway and the LiteLLM guard pass it on; a validator you build yourself takes `fingerprint_key=`).
Without it the field is absent and there is no plain-hash fallback: the detail keeps only value-free
parts such as `{"keyword": "enum"}`, and a repeated value cannot be correlated.

To check whether a value you suspect produced a fingerprint, compute it with the same key:

```
printf '%s' '"open"' | agentsec dlp hash --key env:DLP_KEY --purpose redact
printf '%s' 'evil.example' | agentsec dlp hash --key env:DLP_KEY --purpose redact
```

`--purpose redact` hashes stdin exactly (one trailing newline dropped, no folding), unlike the default
`--purpose allow`, which prints the full `dlp.allow` `match.hmac_sha256` digest of the folded value.

### 5b. Decisions in gateway and LiteLLM records

A gateway or LiteLLM record that decides something carries `action`, and `reason_code` unless it is an
allow. So do the guard's `tool_decision` and `policy_hook` and the `validation` and `injection_signal`
records those two write, and the `tool_decision` of the Claude Code hook and the PDP. The hook's is `ask`
when the person is asked, and `block` when `--block-approvals` refuses instead. Under a PDP's monitor
profile it is `log` with `would_block: true`, as its `pdp_decision` is.

| What happened | `action` | `would_block` |
|---|---|---|
| Refused, removed or withheld | `block` | absent |
| Would have been, but monitor mode let it through | `log` | `true` |
| Passed on changed (redacted), unscanned, or already delivered when the finding was made | `log` | absent |
| Passed | `allow` | absent |

The `validation` record of a redacted answer is `allow`, since the answer went out; `gateway_output_changed` or `litellm_output_changed` beside it is the `log`. In monitor mode nothing is redacted, so that record has `would_block: true`: the finding went out.

A holdback stream can find a violation after it has sent part of the answer. If the part already sent holds everything the answer was refused for, every record of the finding is a plain `log`, since the client has it. If any of it was only in the held part, or the gateway could not check the sent part on its own (out of time, say), `validation` and `gateway_output_changed` are what they are for any refusal: `block`, or `log` with `would_block: true` in monitor mode. `gateway_output_violation_after_delivery` is a `log` either way: it reports what went out. So is `gateway_check_timeout` with `stage: delivered` (`output.check_timeout`): the client has text that no check finished on.

Some requests are refused in monitor mode too, and their records are `block` there as well: a remote image or inline data that is not an image (`input.remote_attachment`), too many text parts to check, and calls on `/mcp`, which are enforced under the monitor profile.

- **No `action`** means no decision: `gateway_request`, `gateway_mcp_request` and `litellm_request` (written before the checks), start and reload records, `litellm_opt_out_ignored` (the checks ran anyway), upstream failures, `dlp_match`, `prompt` and `model_output`, and a `gateway_rejected` whose block another record already holds (`input_blocked`, `outbound_blocked`, `assistant_prefill`, `too_many_parts`) or whose client hung up while sending its request (`bad_request`). The guard's `egress_blocked` has none either: the call's `tool_decision` carries it.
- **One refused request can write several `block` records** (`injection_signal` and `gateway_input_blocked`; `tool_decision` and `gateway_tool_calls_withheld`). Count requests, not records: by `data.request_id` where a record has it (`gateway_rejected`, `gateway_auth_failed`, `gateway_error`), else by `session_id`, which holds the same id on the gateway's other request records. On `/mcp` one `session_id` covers all of a user's calls.
- **`reason_code` is a fixed set**, never content or a tool name: `injection.pattern`, `input.*`, `dlp.*`, `tool.*`, `output.*`, `egress.blocklisted`, `retrieval.*`, `final_body.<reason>`, `budget.exceeded`, `policy.external_*`, `identity.unauthenticated`, `gateway.<error code>` and `litellm.internal_error`, and the tool guard's own codes ([SANDBOX.md](SANDBOX.md)). A call a policy check plugin denied is `tool.denied`; the plugin's name and reason are in `data.reasons`. On LiteLLM, input too long or of a kind no check can read is `input.too_large` or `input.unscannable`, although `data.code` (what the client sees) is `injection` or `dlp_input`.
- **`gateway_tools_removed` and `litellm_tools_removed` list every tool taken out**, so they have one code for possibly two reasons: `tool.undeclared` if any of the tools is not in the policy, `tool.definition_flagged` if all are and their definitions read as an injection. `gateway_tool_definition_flagged` and `litellm_tool_definition_flagged` name the flagged ones, in monitor mode too.
- **Severity and anchoring ignore this `action`.** They come from the event and its `data`, as before: a 401 or 429 is a `block` with low severity, and it waits for the next anchor instead of forcing one, so refused callers cannot make the gateway wait for S3 or Rekor. This goes by the record's name and data, so it also covers records your own code logs under a `gateway_*` or `litellm_*` name, or as `tool_decision`, `validation`, `injection_signal` or `policy_hook` with `verdict`, `allowed` or `blocked` in the data. Give your own records another name if their `block` must anchor at once.
- `data.enforced` and `data.verdict` keep their meaning. In monitor mode `data.verdict` is what the guard answered; the top-level `action` is what happened.
- Exports: OCSF `action` is `Allowed`, `Denied` or `Observed` and `policy.uid` is the reason code. CEF `act` is `allow` or `deny`: monitor mode's `log` is `allow`, any other `log` has no `act`. `audit summary` uses the CEF words. The PDP's `pdp_decision` keeps its fields in `data`, and the exports read them there; the summary counts its `log` as `allow`.

## 6. Export: OCSF and OpenTelemetry

- **OCSF** (Security Lake, Splunk, Sentinel, Elastic): `SyslogSink(format="ocsf")`,
  `HttpSink(format="ocsf")`, or `agentsec audit-export audit.jsonl --key ... --checkpoint anchors/pod-7/`
  (verifies as `audit verify` does, with the same options, printing each record as OCSF JSON once it
  has passed; exit 1 if the log fails). Records map to OCSF 1.5 API Activity (6003) with the security-control
  profile: `action_id`/`disposition_id` from the decision, `policy.uid` = `reason_code`,
  `risk_score` = risk × 100, chain fields in `metadata.uid` and `unmapped`. The decision is read from the
  top-level fields, or from `data` in the guard's `tool_decision` and the PDP's `pdp_decision` records. A
  call allowed only because of monitor mode is `Observed`/`Logged` with `is_alert: true`, not `Allowed`.
- **OpenTelemetry GenAI**: `TeeSink(FileSink(...), BackgroundSink(OtelSink()))`. Tool events become
  `execute_tool {gen_ai.tool.name}` spans with `gen_ai.operation.name`, `gen_ai.tool.name`,
  `gen_ai.tool.call.id`, `gen_ai.agent.id`, `gen_ai.conversation.id`; decisions go in `agentsec.*`
  attributes; a block sets span status ERROR. Only ids, names and decision scalars are exported,
  never prompt, output or argument content. A record whose `ts` OTLP cannot hold (before 1970 or
  after 2554) gets the time of its export. A lone surrogate (a tool named `"x\ud800"`), which
  OTLP's UTF-8 strings cannot hold, becomes U+FFFD. Needs `opentelemetry-api` plus your SDK/exporter.
