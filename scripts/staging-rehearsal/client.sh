#!/bin/bash
# Employee-side checks. Usage: client.sh <identity|after-idp-removal|network|tools|secrets|smoke>
# accept.sh runs its other phases: controls, failover-read, failover-send, approvals, coverage.
# MODE=local: runs on the employee Docker network. MODE=aws: run on the employee host with
# PROXY_URL=http://<gateway-host>:8080 DIRECT_URL=http://<gateway-host>:8443 and UPSTREAM_URLS set
# to the gateway host's stand-in ports (name=url,...).
. "$(dirname "$0")/env.sh"
mkdir -p "$WORK/log"; chmod a+rwX "$WORK/log"
net=""; [ "$MODE" = local ] && net="--network stg-edge --ip $EDGE_NET.50"
docker run --rm $net --read-only --cap-drop ALL -v "$KIT/helpers:/helpers:ro" -v "$WORK/log:/log" \
  $SETTINGS --entrypoint python "$HELPER_IMAGE" /helpers/client.py "$@"
