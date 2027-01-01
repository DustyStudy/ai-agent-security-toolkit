#!/bin/bash
# Start the stand-ins, the gateway and the identity proxy (a sidecar in the gateway's network namespace). Usage: up.sh [bundle-v1|bundle-v2] [gw-only|replica-b]
# replica-b adds a second gateway with its own audit volume and proxy; the two share only state.url
# GW_IMAGE picks the gateway image (for rollback, run again with the older image and the same volume).
set -euo pipefail
. "$(dirname "$0")/env.sh"
[ "$MODE" != own ] || { echo "MODE=own has no stand-ins to start" >&2; exit 1; }
BUNDLE=${1:-bundle-v1}; ONLY=${2:-}
NAMES="models.stg.internal models-b.stg.internal rogue.stg.internal mcp.stg.internal siem.stg.internal"
if [ "$MODE" = aws ]; then
  [ -n "$BIND_ADDR" ] || { echo "MODE=aws: set BIND_ADDR to this host's private IP" >&2; exit 1; }
  docker network inspect stg-edge >/dev/null 2>&1 || docker network create --subnet $EDGE_NET.0/24 stg-edge >/dev/null
  ADD_HOSTS=$(for n in $NAMES; do printf -- '--add-host %s:%s ' $n "$BIND_ADDR"; done)
else
  docker network inspect stg-edge >/dev/null 2>&1 || docker network create --internal --subnet $EDGE_NET.0/24 stg-edge >/dev/null
  docker network inspect stg-backend >/dev/null 2>&1 || docker network create --internal --subnet $BACKEND_NET.0/24 stg-backend >/dev/null
  ADD_HOSTS=""
fi
helper(){ name=$1; ip=$2; alias=$3; port=$4; shift 4
  docker rm -f $name >/dev/null 2>&1 || true
  if [ "$MODE" = aws ]; then net="-p $BIND_ADDR:$port:8443"; else net="--network stg-backend --ip $ip --network-alias $alias"; fi
  docker run -d --name $name $net --read-only --cap-drop ALL --label agentsec-staging=1 \
    -v "$KIT/helpers:/helpers:ro" -v "$WORK/pki:/pki:ro" -v "$WORK/log:/log" -e STUB_NAME=$name \
    -e MCP_HOST=mcp.stg.internal:$PORT_MCP --entrypoint python "$HELPER_IMAGE" "$@" >/dev/null; }
if [ -z "$ONLY" ]; then
  helper stg-model-a $BACKEND_NET.30 models.stg.internal $PORT_MODEL_A /helpers/model_stub.py /pki/models.chain.crt /pki/models.key
  helper stg-model-b $BACKEND_NET.32 models-b.stg.internal $PORT_MODEL_B /helpers/model_stub.py /pki/models.chain.crt /pki/models.key
  helper stg-rogue $BACKEND_NET.33 rogue.stg.internal $PORT_ROGUE /helpers/model_stub.py /pki/rogue-models.chain.crt /pki/rogue-models.key
  helper stg-mcp $BACKEND_NET.31 mcp.stg.internal $PORT_MCP /helpers/mcp_stub.py /pki/mcp.chain.crt /pki/mcp.key
  helper stg-siem $BACKEND_NET.40 siem.stg.internal $PORT_SIEM /helpers/siem_stub.py /pki/siem.chain.crt /pki/siem.key
fi
# The proxy shares the gateway's network namespace, so it must be recreated whenever the gateway is.
S=""; IP=10; BIP=20; PORT=$PROXY_PORT
if [ "$ONLY" = replica-b ]; then S=-b; IP=11; BIP=21; PORT=$((PROXY_PORT + 1)); fi
docker rm -f stg-proxy$S stg-gateway$S >/dev/null 2>&1 || true
pub=""; [ "$MODE" = aws ] && pub="-p $BIND_ADDR:$PORT:8080"  # the proxy's port is published on the gateway container
for v in stg-data$S stg-state; do
  docker volume inspect $v >/dev/null 2>&1 || docker volume create --label agentsec-staging=1 $v >/dev/null
done
# state.url on one host: a SQLite file both replicas mount. The gateway's user must own the folder.
docker run --rm --user 0 -v stg-state:/s --entrypoint chown "$GW_IMAGE" 10001:10001 /s
docker create --name stg-gateway$S --network stg-edge --ip $EDGE_NET.$IP $pub $ADD_HOSTS --label agentsec-staging=1 \
  --read-only --cap-drop ALL --security-opt no-new-privileges --stop-timeout 35 \
  -v "$WORK/conf/gateway.yaml:/etc/agentsec/gateway.yaml:ro" -v "$WORK/conf/bundle-signing.pub:/etc/agentsec/bundle-signing.pub:ro" \
  -v "$WORK/conf/pki:/etc/agentsec/pki:ro" -v "$WORK/conf/$BUNDLE:/etc/agentsec/bundle:ro" -v stg-data$S:/var/lib/agentsec \
  -v stg-state:/var/lib/agentsec-state -e AGENTSEC_STATE_URL=sqlite:////var/lib/agentsec-state/state.db \
  -e AGENTSEC_DLP_FINGERPRINT_KEY="$(cat "$WORK/host/dlp.key")" -e SIEM_TOKEN=siem-staging-token-0123456789 \
  -e APPROVALS_WEBHOOK=https://siem.stg.internal:$PORT_SIEM/chat \
  -e SSL_CERT_FILE=/etc/agentsec/pki/trust-bundle.crt -e AGENTSEC_PROXY_SECRET="$(cat "$WORK/host/proxy.secret")" \
  "$GW_IMAGE" serve --config /etc/agentsec/gateway.yaml >/dev/null
[ "$MODE" = local ] && docker network connect --ip $BACKEND_NET.$BIP stg-backend stg-gateway$S
docker start stg-gateway$S >/dev/null
docker run -d --name stg-proxy$S --network container:stg-gateway$S --read-only --cap-drop ALL --label agentsec-staging=1 \
  -v "$KIT/helpers:/helpers:ro" -v "$WORK/idp:/idp:ro" -e AGENTSEC_PROXY_SECRET="$(cat "$WORK/host/proxy.secret")" \
  --entrypoint python "$HELPER_IMAGE" /helpers/proxy.py >/dev/null
sleep 4; docker ps --filter label=agentsec-staging=1 --format '{{.Names}} {{.Status}}'
