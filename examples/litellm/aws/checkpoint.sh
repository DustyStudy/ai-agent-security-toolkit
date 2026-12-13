#!/bin/sh
# Anchors the head of each agentsec LiteLLM audit file in S3, for truncation detection
# (docs/LITELLM.md, "Audit events"): for every /var/log/agentsec/litellm-*.jsonl it writes the
# last complete record's {"seq": ..., "hash": "..."} to
#   s3://$AUDIT_BUCKET/agentsec/litellm/checkpoints/$AUDIT_SOURCE_ID/<file-name>/<UTC time>.json
# The bucket's default Object Lock retention protects each object. Verify a copy later with
#   agentsec audit verify --checkpoint <that .json> <copy of the file>
#
# Needs: POSIX sh, tail, wc, jq, aws CLI v2 (the public.ecr.aws/aws-cli/aws-cli image has all).
# Credentials: the standard AWS chain (ECS task role, instance profile); none in here.
# Env: AUDIT_BUCKET; AUDIT_SOURCE_ID (default on ECS: the task id); AUDIT_DIR (default
# /var/log/agentsec); CHECKPOINT_INTERVAL seconds (default 300, 0 = one pass and exit).
# GovCloud: set AWS_USE_FIPS_ENDPOINT=true.
set -u

: "${AUDIT_BUCKET:?set AUDIT_BUCKET}"
AUDIT_DIR=${AUDIT_DIR:-/var/log/agentsec}
INTERVAL=${CHECKPOINT_INTERVAL:-300}
if [ -z "${AUDIT_SOURCE_ID:-}" ] && [ -n "${ECS_CONTAINER_METADATA_URI_V4:-}" ]; then
  AUDIT_SOURCE_ID=$(curl -fsS "$ECS_CONTAINER_METADATA_URI_V4/task" | jq -r '.TaskARN | split("/") | last')
fi
: "${AUDIT_SOURCE_ID:?set AUDIT_SOURCE_ID (host name or task id)}"
TMP=${TMPDIR:-/tmp}/agentsec-checkpoint.$$

# {"seq","hash"} of the last complete line of $1 on stdout; fails if there is none.
head_of() {
  tail -n 2 "$1" > "$TMP.tail" || return 1  # one read, so the two checks below agree
  if [ "$(tail -c 1 "$TMP.tail" | wc -l)" -eq 1 ]; then
    tail -n 1 "$TMP.tail" > "$TMP.line"
  else
    # No newline at the end: a write in progress (or torn). Use the line before it.
    [ "$(wc -l < "$TMP.tail")" -ge 1 ] || return 1
    head -n 1 "$TMP.tail" > "$TMP.line"
  fi
  jq -ce 'select((.seq | type) == "number" and (.hash | type) == "string") | {seq, hash}' "$TMP.line"
}

pass() {
  rc=0
  stamp=$(date -u +%Y%m%dT%H%M%SZ)
  for f in "$AUDIT_DIR"/litellm-*.jsonl; do
    [ -f "$f" ] || continue
    name=${f##*/}
    if ! head_of "$f" > "$TMP.json"; then
      echo "checkpoint: no complete record in $f yet" >&2
      continue
    fi
    # Unchanged since the last upload (an idle or dead worker's file): nothing new to anchor.
    if [ -f "$TMP.last.$name" ] && [ "$(cat "$TMP.json")" = "$(cat "$TMP.last.$name")" ]; then
      continue
    fi
    key="agentsec/litellm/checkpoints/$AUDIT_SOURCE_ID/$name/$stamp.json"
    if aws s3api put-object --bucket "$AUDIT_BUCKET" --key "$key" --body "$TMP.json" \
      --content-type application/json --checksum-algorithm SHA256 --if-none-match '*' > /dev/null; then
      echo "checkpoint: s3://$AUDIT_BUCKET/$key $(cat "$TMP.json")"
      cp "$TMP.json" "$TMP.last.$name"
    else
      echo "checkpoint: upload failed for $f" >&2
      rc=1
    fi
  done
  rm -f "$TMP.tail" "$TMP.line" "$TMP.json"
  return $rc
}

[ "$INTERVAL" -eq 0 ] && { pass; exit; }
# One last pass on stop (ECS and compose send SIGTERM), after the proxy has stopped writing.
trap 'pass; exit $?' TERM INT
while :; do
  pass
  sleep "$INTERVAL" &
  wait $!
done
