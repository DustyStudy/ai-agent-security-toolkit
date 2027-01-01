#!/bin/bash
# Acceptance check with evidence. Usage: accept.sh <controls|failover|approvals|coverage> [calls|evidence]
#   controls: a permitted read, a denied write, direct access, and the audit records of each call
#   failover: a sensitive read on replica A, A stopped, the value sent to a public sink on replica B
#   approvals: writes that are approved, refused, self-approved and left to expire (MODE=local)
#   coverage: the calls of COVERAGE_CASES, and whether every write-capable tool has an allowed and a denied one
# calls runs on the employee side, evidence where the logs and upstreams are; without it, both run here.
# Writes $WORK/log/<check>-client.jsonl and <check>-evidence.json. Exits 1 unless every check passes.
set -uo pipefail
. "$(dirname "$0")/env.sh"
CHECK=${1:-}; PART=${2:-both}; CALLS=$WORK/log/$CHECK-client.jsonl
[[ "$CHECK $PART" =~ ^(controls|failover|approvals|coverage)\ (calls|evidence|both)$ ]] || { sed -n 2,8p "$0" >&2; exit 2; }
[ "$CHECK" != approvals ] || [ "$MODE" = local ] || { echo "approvals answers its own requests, so it needs the stand-ins: MODE=local" >&2; exit 2; }
[ "$CHECK $MODE" != "coverage aws" ] || { echo "coverage runs with MODE=local or MODE=own" >&2; exit 2; }
mkdir -p "$WORK/log"; chmod a+rwX "$WORK/log"; rm -f "$WORK/log/$CHECK-evidence.json"

policy=()
if [ "$CHECK" = coverage ]; then
  [ "$MODE" != local ] || { COVERAGE_CASES=${COVERAGE_CASES:-$KIT/conf/coverage-cases.json}; BUNDLE_DIR=$WORK/conf/${BUNDLE:-bundle-v1}; BUNDLE_KEY=$WORK/conf/bundle-signing.pub; }
  if [ "$PART" != evidence ]; then
    cat "${COVERAGE_CASES:?set it to your cases file}" > "$WORK/log/.cases" && mv "$WORK/log/.cases" "$WORK/log/coverage-cases.json" && chmod a+r "$WORK/log/coverage-cases.json" || exit 1
  fi
  if [ "$PART" != calls ]; then  # before any call is made
    [ -f "${BUNDLE_DIR:?set it to the approved bundle}/manifest.sig" ] && [ -f "${BUNDLE_KEY:?set it to the bundle public key}" ] || { echo "no signed bundle in BUNDLE_DIR, or no BUNDLE_KEY" >&2; exit 2; }
    [[ $BUNDLE_DIR == /* || $BUNDLE_DIR == ?:* ]] || BUNDLE_DIR=$PWD/$BUNDLE_DIR  # Docker takes a bare name for a volume
    [[ $BUNDLE_KEY == /* || $BUNDLE_KEY == ?:* ]] || BUNDLE_KEY=$PWD/$BUNDLE_KEY
    policy=(-v "$BUNDLE_DIR:/policy/bundle:ro" -v "$BUNDLE_KEY:/policy/key.pub:ro" -e BUNDLE_PATH=/policy/bundle -e BUNDLE_KEY_FILE=/policy/key.pub)
  fi
fi

if [ "$PART" != evidence ]; then
  : > "$CALLS"
  if [ "$CHECK" != failover ]; then
    "$KIT/client.sh" "$CHECK" | tee -a "$CALLS" || exit 1
  else
    [ "$MODE" = local ] && STOP_A=${STOP_A:-docker kill stg-gateway}
    : "${STOP_A:?set STOP_A to the command that stops replica A}"
    "$KIT/client.sh" failover-read | tee -a "$CALLS" || exit 1
    bash -c "$STOP_A" >&2 || { echo "STOP_A failed" >&2; exit 1; }
    "$KIT/client.sh" failover-send | tee -a "$CALLS" || exit 1
  fi
fi

if [ "$PART" != calls ]; then
  if [ "$MODE" != own ]; then
    # The gateway's replica id is its container id, so each record names the container that wrote it.
    REPLICA_IMAGES=$(for c in $(docker ps -aq --filter label=agentsec-staging=1 --filter name=stg-gateway); do
      image=$(docker inspect --format '{{.Image}}' $c)
      echo "$c=$(docker image inspect --format '{{if .RepoDigests}}{{index .RepoDigests 0}}{{else}}{{.Id}}{{end}}' $image)"
    done | paste -sd,)
    case $GW_IMAGE in
      *@sha256:*) IMAGE_DIGEST=${GW_IMAGE#*@} ;;
      *) IMAGE_DIGEST=$(docker image inspect --format '{{if .RepoDigests}}{{index .RepoDigests 0}}{{else}}{{.Id}}{{end}}' "$GW_IMAGE"); IMAGE_DIGEST=${IMAGE_DIGEST#*@} ;;
    esac
    # The revision the gateway must report: from the signed bundle on this host, not from the gateway.
    POLICY_REV=$(docker run --rm --network none -v "$WORK/conf:/c:ro" --entrypoint agentsec "$HELPER_IMAGE" \
      bundle verify /c/${BUNDLE:-bundle-v1} --public-key /c/bundle-signing.pub | sed -n 's/^bundle ok: \([^,]*\),.*/\1/p')
  fi
  : "${IMAGE_DIGEST:?set it to the approved digest, sha256:...}" "${POLICY_REV:?set it to the approved policy revision}"
  export REPLICA_IMAGES IMAGE_DIGEST POLICY_REV
  net=""; [ "$MODE" = local ] && net="--network stg-backend --ip $BACKEND_NET.50"
  docker run --rm $net --read-only --cap-drop ALL -v "$KIT/helpers:/helpers:ro" -v "$WORK/log:/log" ${policy[@]+"${policy[@]}"} $SETTINGS \
    --entrypoint python "$HELPER_IMAGE" /helpers/evidence.py /log/$CHECK-client.jsonl /log/$CHECK-evidence.json
else
  ! grep -q '"pass": false' "$CALLS"
fi
