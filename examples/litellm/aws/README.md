# Audit log to CloudWatch Logs and S3 (LiteLLM on AWS)

Ships the agentsec LiteLLM audit files (`/var/log/agentsec/litellm-{pid}.jsonl`, one hash-chained file per worker, [docs/LITELLM.md, "Audit events"](../../../docs/LITELLM.md#audit-events)) to:

- CloudWatch Logs group `/agentsec/litellm/audit`, one log stream per audit file, for search;
- S3 under `s3://<audit-bucket>/agentsec/litellm/audit/`, with Object Lock, as the copy you verify.

It also writes checkpoints (`{"seq": ..., "hash": "..."}` of each file's last record) to `s3://<audit-bucket>/agentsec/litellm/checkpoints/`, so `agentsec audit verify --checkpoint` can detect a truncated or rebuilt log. The plugin writes no checkpoints itself.

Two sidecars share the audit volume read-only; neither changes it:

- `audit-shipper`: AWS for Fluent Bit 3.5.12 (Fluent Bit 5.1.5), pinned by digest. It tails the files and sends each line unchanged.
- `audit-checkpoint`: the AWS CLI image (2.43.7, pinned by digest) running `checkpoint.sh` every 5 minutes, and once more when it is stopped.

| File | What |
|---|---|
| `fluent-bit.yaml` | Fluent Bit config: tail input, CloudWatch Logs and S3 outputs |
| `checkpoint.sh` | Checkpoint writer (POSIX sh, `jq`, AWS CLI) |
| `compose.aws.yaml` | Overlay for `examples/litellm/docker/compose.yaml` |
| `ecs-task-fragment.json` | The same two sidecars for an ECS (Fargate) task definition |
| `iam-task-role-policy.json` | Task role policy: write only, no delete |
| `s3-bucket-policy.json` | Bucket policy: TLS only, no deletes under the two prefixes |

Placeholders: `<partition>` is `aws`, or `aws-us-gov` in GovCloud. `<region>`, `<account-id>`, `<audit-bucket>` and the two key ids are yours. Never write `arn:aws:` by hand into a GovCloud policy.

## AWS resources to create first

Create these with your own IaC; nothing here creates them, and the shippers cannot (no `logs:CreateLogGroup`, `auto_create_group: false`).

CloudWatch Logs group `/agentsec/litellm/audit`:

- Encrypted with a customer managed KMS key (rotation on, deletion window 7 to 30 days). The key policy allows `logs.<region>.amazonaws.com` to use it, limited by `kms:EncryptionContext:aws:logs:arn` to this group's ARN. AWS's CloudWatch Logs KMS page also requires KMS permissions, through `kms:ViaService` `logs.<region>.amazonaws.com`, for every principal that calls `PutLogEvents`, `GetLogEvents`, `FilterLogEvents` or `StartQuery` on the group: the task role (`iam-task-role-policy.json`) and the readers (see "Who reads the logs"). The action set is the one AWS's page shows; it was not narrowed or tested.
- An explicit retention period, as your records policy says. Pick it together with the S3 default retention: the records hold short prompt fragments (docs/LITELLM.md, "Configuration", `agentsec_log_content`), and Object Lock compliance retention cannot be shortened later.
- No log-group resource policy is needed: the task role is in the same account, and its identity policy grants the writes.
- Guard it with an SCP or permissions boundary that denies `logs:DeleteLogGroup`, `logs:DeleteLogStream`, `logs:PutRetentionPolicy`, `logs:DeleteRetentionPolicy` and `logs:DisassociateKmsKey` on this group to everyone but a break-glass role. CloudWatch is the searchable copy; S3 is the copy that cannot be changed.

S3 bucket `<audit-bucket>`:

- Object Lock on, **compliance** mode, with a **default retention** period. The shippers set no retention per object; the default retention applies to every object they write, so the task role needs no `s3:PutObjectRetention`.
- Versioning on (Object Lock needs it).
- Default encryption SSE-KMS with its own customer managed key (rotation on, deletion window 7 to 30 days). The key policy lets the task role use `kms:GenerateDataKey` (see `iam-task-role-policy.json`) and the verify role `kms:Decrypt`.
- Block Public Access: all four settings on.
- Server access logging to a separate log bucket. AWS requires SSE-S3 (not SSE-KMS) default encryption on that log bucket.
- Bucket policy from `s3-bucket-policy.json`: denies any request without TLS, any delete under `agentsec/litellm/audit/` and `agentsec/litellm/checkpoints/`, and any checkpoint write without `If-None-Match: *`, so an existing checkpoint cannot be replaced by a new current version (`checkpoint.sh` sends the header; Fluent Bit cannot, so the deny covers the checkpoint prefix only). Expire old data with a lifecycle rule after the retention period, not with delete calls. On a versioned bucket an `Expiration` action only adds a delete marker: add `NoncurrentVersionExpiration` and expired-delete-marker cleanup to actually remove it.
- Both key policies must either keep the statement that lets the account's IAM policies grant access (the account root) or name the task role and readers directly. Otherwise `iam-task-role-policy.json` has no effect on the key and every write fails with AccessDenied.

Task role (ECS) or instance profile (Docker on EC2): `iam-task-role-policy.json`. It allows `logs:CreateLogStream` and `logs:PutLogEvents` on the group, `s3:PutObject` on the two prefixes, `kms:GenerateDataKey` on the bucket key only through S3, and the log group key only through CloudWatch Logs (`kms:ViaService`). No log or object read, no delete. Verifying needs a separate role with `s3:ListBucket`, `s3:GetObject` and `kms:Decrypt`.

Limit: the proxy container gets the same credentials (on ECS the task role reaches every container in the task; on EC2 the instance profile is reachable over IMDS). So the proxy can add audit objects, log events and checkpoints, though it cannot change or delete what is already in S3 (Object Lock, plus the bucket policy's overwrite deny on checkpoints). Verifying against every checkpoint (see "Verify") makes added checkpoints harmless. For stronger separation, give the checkpointer credentials the proxy cannot reach (not the task role or instance profile). Not done here.

## Docker (examples/litellm/docker)

Add to `examples/litellm/docker/.env`:

```bash
AWS_REGION=<region>
AUDIT_BUCKET=<audit-bucket>
AUDIT_SOURCE_ID=<host name>    # unique per audit volume; change it if you ever recreate the volume
```

Then, from `examples/litellm/docker`:

```bash
docker compose -f compose.yaml -f ../aws/compose.aws.yaml up -d --build
docker compose -f compose.yaml -f ../aws/compose.aws.yaml logs audit-shipper audit-checkpoint
```

`compose.yaml` is not changed. The overlay makes `litellm` depend on both sidecars, so Compose stops the proxy first and the sidecars see its last records. Credentials come from the standard AWS chain. On EC2 that is the instance profile; containers on the default bridge network reach IMDSv2 only with a hop limit of 2. Put no keys in `.env`.

## ECS (Fargate)

A plain sidecar tailing a shared volume, not FireLens: FireLens routes a container's stdout and stderr, and the audit log is a file. Merge `ecs-task-fragment.json` into your task definition (cpu, memory, network, execution role, the proxy's ports and secrets stay as they are).

Three images, each pushed to your registry and referenced by digest:

```dockerfile
# agentsec-litellm: your image from examples/litellm/docker/Dockerfile, plus one line.
# Fargate creates a bind-mount volume as root 0755 unless the image declares it as a VOLUME;
# then it copies the image's directory, which that Dockerfile gives to UID 65532.
FROM <registry>/agentsec-litellm@sha256:<digest>
VOLUME ["/var/log/agentsec"]
```

```dockerfile
# agentsec-audit-shipper
FROM public.ecr.aws/aws-observability/aws-for-fluent-bit:3.5.12@sha256:6771a6d70440558d5f910e67a59e54c6a43a48e525b8bd4296bb334b1b8f6be2
COPY fluent-bit.yaml /fluent-bit/etc/agentsec.yaml
```

```dockerfile
# agentsec-audit-checkpoint
FROM public.ecr.aws/aws-cli/aws-cli:2.43.7@sha256:7c55c4b0a46756763006bc78766dcbcbb30f1642f26a5ec73b31af255bff12bd
COPY checkpoint.sh /usr/local/bin/checkpoint.sh
```

Without the `VOLUME` line the proxy cannot write its audit file and does not start (`AgentsecConfigError`, docs/LITELLM.md, "Failure behaviour").

`AUDIT_SOURCE_ID` is the ECS task id, read from the task metadata endpoint: by the shipper's command (`curl` and `sed`, the Fluent Bit image has no `jq`) and by `checkpoint.sh`. Both sidecars are non-essential with a restart policy: a crashed shipper restarts and resumes from its offsets without stopping the proxy. The proxy depends on both (`START`), so ECS stops it first. `stopTimeout` is 120 s, the Fargate maximum; Fluent Bit keeps sending for 30 s after SIGTERM (`grace`). When the task stops, its volumes go with it: anything not shipped by then is lost, so watch the shipper's own log (`<ecs-container-log-group>`).

## How shipping behaves

These were checked locally with the pinned image (see the end of this file), except where marked.

- Each line goes out byte for byte. The tail input puts the line in the record's `log` key; both outputs send only that key (`log_key: log`). CloudWatch gets one event per line; S3 gets JSON lines.
- Exception: the CloudWatch output cuts any event over 1,000,000 bytes (warning `Truncating event which is larger than max size allowed by CloudWatch`), so a very large record arrives there as broken JSON. CloudWatch is the copy to search; S3 is the copy to verify.
- A last line without its newline (a write in progress) is held back until its newline arrives, then shipped whole.
- Offsets are in `tail.db` on the `shipper-state` volume, with unsent records and the S3 buffer. A graceful restart resumes exactly. After a crash or kill, Fluent Bit may ship a few records again (at-least-once); nothing is skipped. The verify steps below drop exact duplicates.
- A worker restarted with a new pid writes a new file; it is picked up within 10 s (`refresh_interval`) and shipped from its first line.
- When the proxy restarts after a torn write, agentsec moves the broken fragment to `litellm-<pid>.jsonl.torn-<time>` and cuts the file back to its last complete record. Fluent Bit sees the file shrink and ships the **whole file again**: the copy then holds every earlier record twice. The fragment is never shipped (`.torn-` files do not match the glob). The verify steps below drop exact duplicates.
- With `AGENTSEC_AUDIT_MAX_BYTES` set, a full file is renamed to `litellm-<pid>.jsonl.seg-<seq>`. Fluent Bit reads the renamed file for another 60 s (`rotate_wait`) and goes on with the new one under the same S3 prefix. If the shipper is down or further behind than that, the rest of the closed file is not shipped: the verify below then reports a `sequence gap`, and you upload that segment by hand. Check that before you archive one. Checkpoints need no change, since `seq` runs on. Not tested.
- A record longer than 1 MiB (`buffer_max_size`) stops shipping of that file. `skip_long_lines` would drop the record instead, and the copy would no longer verify. Not tested.
- CloudWatch stream: `<AUDIT_SOURCE_ID>.audit.var.log.agentsec.litellm-<pid>.jsonl`.
- S3 object: `agentsec/litellm/audit/<AUDIT_SOURCE_ID>/litellm-<pid>/YYYY/MM/DD/<time of first record>Z-<uuid>.jsonl`, uploaded every minute or 1 MiB (`upload_timeout`, `total_file_size`). Uploads send Content-MD5, which Object Lock requires. Both outputs keep retrying (`retry_limit`; the S3 plugin would cap `no_limits` to 5 and then quarantine the chunk, so it gets a large number), and an outage backs up on `shipper-state`. Alert on `[error]` and `[warn]` lines in the shipper's log, including `will not retry` and `Truncating event`. Not tested against AWS.

## Checkpoints

Every 5 minutes (`CHECKPOINT_INTERVAL`), `checkpoint.sh` takes the last complete line of each `litellm-*.jsonl` (a last line without its newline is skipped), and, if it changed since the last pass, writes its `seq` and `hash` to

```
s3://<audit-bucket>/agentsec/litellm/checkpoints/<AUDIT_SOURCE_ID>/litellm-<pid>.jsonl/<YYYYMMDDTHHMMSSZ>.json
```

A checkpoint proves that the file held that record at that time. A later copy that ends before it, or holds another record at that `seq`, fails `agentsec audit verify --checkpoint`. A checkpoint made later from an already truncated file proves nothing about the earlier truncation (docs/LITELLM.md, "Audit events"), so keep the interval short. `CHECKPOINT_INTERVAL=0` runs one pass and exits, for a scheduled job instead of a loop.

## Verify

Rebuild one file from S3 (the reader role needs `s3:ListBucket`, `s3:GetObject`, `kms:Decrypt`). Objects can overlap after a torn-write restart, so merge by `seq`, keep exact duplicates once, and stop on two different records with one `seq`:

```bash
SRC=<AUDIT_SOURCE_ID> F=litellm-<pid>
aws s3 cp --recursive "s3://<audit-bucket>/agentsec/litellm/audit/$SRC/$F/" "parts/$F/"
python3 - "parts/$F" "$F.jsonl" <<'EOF'
import json, pathlib, sys
lines = {}
for part in sorted(pathlib.Path(sys.argv[1]).rglob("*.jsonl")):
    for line in part.read_bytes().splitlines():
        seq = json.loads(line)["seq"]
        if lines.setdefault(seq, line) != line:
            sys.exit(f"two different records with seq {seq}")
pathlib.Path(sys.argv[2]).write_bytes(b"".join(lines[s] + b"\n" for s in sorted(lines)))
EOF
```

Verify against **every** checkpoint of the file, not only the newest. A file that was truncated and then written on reuses the lost `seq` numbers with new hashes; checkpoints taken after that anchor the new records and pass, and only the older ones catch it.

```bash
aws s3 cp --recursive "s3://<audit-bucket>/agentsec/litellm/checkpoints/$SRC/$F.jsonl/" "cps/$F/"
rc=0
for cp in "cps/$F"/*.json; do
  agentsec audit verify --checkpoint "$cp" "$F.jsonl" > /dev/null || { echo "failed: $cp"; rc=1; }
done
echo "rc=$rc"    # 0: the file holds every anchored record
```

Each `agentsec audit verify` exits 0 intact, 1 tampered, 2 error or empty, and prints the reason on stderr. S3 lags by up to a minute (more while it retries), so a checkpoint from the last few minutes may fail with `log ends before checkpoint seq`; check again once the shipper has caught up. Any other failure is real.

A gap in `seq` fails the verify (`sequence gap`), so a missing S3 object shows up. To check the live file on the volume instead: `docker compose cp litellm:/var/log/agentsec ./audit`, then the same loop.

Record counts in CloudWatch Logs Insights (group `/agentsec/litellm/audit`):

```
stats count(*) as records, min(seq) as first_seq, max(seq) as last_seq by @logStream
| sort @logStream
```

For a complete stream without duplicates, `records` = `last_seq - first_seq + 1`, and `last_seq` matches `agentsec audit verify`'s count minus 1. More records than that means a re-ship after a torn write or a shipper crash. Logs Insights extracts at most 200 fields per JSON event; a record with more fields may show no `seq`.

## Who reads the logs, and alarms

The records hold short prompt fragments (strings up to 64 characters, after DLP redaction). Give read access to a named reader role, not to the task role, and keep its member list short. The rollout runbook (docs/litellm-poc/ROLLOUT_RUNBOOK.md) names who does the daily review.

Reader role (IAM action names from AWS's service authorization reference for CloudWatch Logs; not tested):

- Logs Insights and stream reads: `logs:StartQuery`, `logs:GetQueryResults`, `logs:FilterLogEvents`, `logs:GetLogEvents`, `logs:DescribeLogStreams` on `arn:<partition>:logs:<region>:<account-id>:log-group:/agentsec/litellm/audit` and the same ARN with `:*`. `logs:DescribeLogGroups`, `logs:DescribeQueries` and `logs:StopQuery` take no resource type: `"Resource": "*"`.
- The log group key, as in the task role's `UseLogGroupKeyThroughLogs` statement (`kms:ViaService` `logs.<region>.amazonaws.com`).
- Verifying from S3: `s3:ListBucket` on the bucket, `s3:GetObject` on the two prefixes, `kms:Decrypt` on the bucket key through S3.

Alarms (create them with your IaC; nothing here does):

- **Shipping stopped.** `AWS/Logs` `IncomingLogEvents`, dimension `LogGroupName` = `/agentsec/litellm/audit`, Sum over 5 minutes below 1, missing data treated as breaching, in hours with traffic. Every request writes a `litellm_request` record, so traffic with no events means the shipper is down or denied.
- **Shipper or checkpoint errors.** On ECS, a metric filter on `<ecs-container-log-group>` for `"[error]"`, `"[warn]"` and `"upload failed"`; alarm on any match. With Docker the same lines are in `docker compose logs`; ship them with the host's log agent or read them daily.
- **Backlog.** In Logs Insights, `@timestamp` is the time Fluent Bit read the line and `@ingestionTime` the time CloudWatch received it (`fields @timestamp, @ingestionTime`); a growing gap is a backlog on `shipper-state`. Not tested against AWS.
- **Config change.** A metric filter on the audit group with pattern `{ $.event = "litellm_start" }`; alarm on a match outside a deploy window, then read the runbook's query 9 for mode and file hashes.

## GovCloud

- ARNs: partition `aws-us-gov`; `kms:ViaService` is `s3.us-gov-west-1.amazonaws.com` and `logs.us-gov-west-1.amazonaws.com` (or `us-gov-east-1`).
- CloudWatch Logs: AWS lists only the regional endpoint (`logs.us-gov-west-1.amazonaws.com`) for GovCloud, so `fluent-bit.yaml` needs no endpoint.
- S3: uncomment `endpoint: https://s3-fips.us-gov-west-1.amazonaws.com` in `fluent-bit.yaml` (the S3 output always uses path-style addressing), and set `AWS_USE_FIPS_ENDPOINT=true` for `checkpoint.sh`. Set it on the LiteLLM container too if that uses a `kms:` key or S3 anchors: agentsec then refuses to start on any other endpoint ([KEYS.md](../../../docs/KEYS.md#fips-endpoints)).
- Do not turn on Fluent Bit's `security.fips_mode`: the S3 output then refuses `send_content_md5` (it uses MD5), and Object Lock needs a checksum on every upload, so S3 shipping would not start. The FIPS endpoint still applies.
- Keep GovCloud audit data in GovCloud: the bucket, keys and log group in the same partition.

## What was tested locally (no AWS)

The pinned image's `--dry-run` accepts `fluent-bit.yaml` (and rejects a misspelt key); the same service and input sections with a local `file` output (`template: '{log}'`) wrote lines byte-identical to an audit file written by agentsec's `AuditLogger`, including through a partial last line, a restart, a new pid file and a torn-write cut; `checkpoint.sh` with a stand-in `aws` wrote checkpoints that `agentsec audit verify --checkpoint` accepted for the full file and rejected for a copy missing its last record. `checkpoint.sh` in the pinned AWS CLI image skipped unchanged files; after a truncate-and-resume, the newest checkpoint still passed and the verify loop failed on the older ones. Against an unreachable S3 endpoint, `retry_limit: no_limits` was capped to 5 and the chunk quarantined; `100000` kept retrying.
