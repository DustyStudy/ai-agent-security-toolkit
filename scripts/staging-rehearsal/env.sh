# Settings shared by setup.sh, up.sh and client.sh. MODE=local: everything on one Docker host, on two
# internal networks. MODE=aws: this host runs the gateway and its stand-ins; employees are on another
# host (or subnet) and reach only the identity proxy on PROXY_PORT; security groups do the isolation.
# MODE=own: no stand-ins; client.sh and accept.sh check your deployment (README, "Your own staging").
KIT=$(cd "$(dirname "${BASH_SOURCE[0]}")" && { pwd -W 2>/dev/null || pwd; })  # -W: Git Bash, a path Docker takes
export MSYS_NO_PATHCONV=1
WORK=${WORK:-$KIT/work}
MODE=${MODE:-local}
: "${GW_IMAGE:?set it, e.g. ghcr.io/dustystudy/ai-agent-security-toolkit@sha256:<digest>}"
HELPER_IMAGE=${HELPER_IMAGE:-$GW_IMAGE}             # any image with the gateway extras (python, mcp, uvicorn)
PROXY_PORT=${PROXY_PORT:-8080}
EDGE_NET=${EDGE_NET:-172.28.0}; BACKEND_NET=${BACKEND_NET:-172.29.0}  # /24 prefixes; change them if Docker says they overlap
if [ "$MODE" = aws ]; then
  # Publish only on the host's private address (the one security groups govern), never 0.0.0.0.
  BIND_ADDR=${BIND_ADDR:-$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}' || true)}
  PORT_MODEL_A=9441; PORT_MODEL_B=9442; PORT_ROGUE=9443; PORT_MCP=9444; PORT_SIEM=9445
else
  PORT_MODEL_A=8443; PORT_MODEL_B=8443; PORT_ROGUE=8443; PORT_MCP=8443; PORT_SIEM=8443
fi
if [ "$MODE" = local ]; then
  PROXY_URL=${PROXY_URL:-http://$EDGE_NET.10:8080}; DIRECT_URL=${DIRECT_URL:-http://$EDGE_NET.10:8443}
  PROXY_B_URL=${PROXY_B_URL:-http://$EDGE_NET.11:8080}
  APPROVALS_URL=${APPROVALS_URL:-http://$EDGE_NET.10:8081}
  UPSTREAM_URLS=${UPSTREAM_URLS:-model-a=https://$BACKEND_NET.30:8443,mcp=https://$BACKEND_NET.31:8443,model by name=https://models.stg.internal:8443}
fi
if [ "$MODE" = local ]; then  # the accounts of conf/coverage-cases.json
  for u in bob carol grace judy; do export "COVERAGE_USER_$(echo $u | tr a-z A-Z)=Cookie: sso=$u@stg.example"; done
fi
# What the helper containers are given, when set (accept.sh; README lists them).
SETTINGS="-e PROXY_URL -e APPROVALS_URL -e PROXY_B_URL -e DIRECT_URL -e DIRECT_HEADERS -e UPSTREAM_URLS -e SSL_CERT_FILE -e USER_HEADER -e READ_TOOL -e READ_ARGS -e DENY_TOOL -e DENY_ARGS \
  -e FLOW_USER_HEADER -e FLOW_READ_TOOL -e FLOW_READ_ARGS -e FLOW_VALUE -e FLOW_SINK_TOOL -e FLOW_SINK_ARGS \
  -e AUDIT_LOG -e AUDIT_LOG_HEADER -e DOWNSTREAM_LOG -e DOWNSTREAM_LOG_HEADER -e REPLICA_IMAGES -e IMAGE_DIGEST -e POLICY_REV -e WAIT_S"
for v in "${!COVERAGE_USER_@}"; do SETTINGS="$SETTINGS -e $v"; done
export PROXY_URL APPROVALS_URL DIRECT_URL PROXY_B_URL UPSTREAM_URLS EDGE_NET BACKEND_NET
export BIND_ADDR KIT WORK MODE GW_IMAGE HELPER_IMAGE PROXY_PORT PORT_MODEL_A PORT_MODEL_B PORT_ROGUE PORT_MCP PORT_SIEM
