#!/bin/bash
# Employee-side checks. Usage: client.sh <identity|mint|after-idp-removal|after-offboard|network|tools|secrets|smoke>
# MODE=local: runs on the employee Docker network. MODE=aws: run on the employee host with
# PROXY_URL=http://<gateway-host>:8080 DIRECT_URL=http://<gateway-host>:8443 and UPSTREAM_URLS set
# to the gateway host's stand-in ports (name=url,...).
. "$(dirname "$0")/env.sh"
mkdir -p "$WORK/log"; chmod a+rwX "$WORK/log"
if [ "$MODE" = aws ]; then net=""; else net="--network stg-edge --ip 172.28.0.50"; fi
docker run --rm $net --read-only --cap-drop ALL -v "$KIT/helpers:/helpers:ro" -v "$WORK/log:/log" \
  -e PROXY_URL -e DIRECT_URL -e UPSTREAM_URLS --entrypoint python "$HELPER_IMAGE" /helpers/client.py "$@"
