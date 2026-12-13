# Settings shared by setup.sh, up.sh and client.sh. MODE=local: everything on one Docker host, on two
# internal networks. MODE=aws: this host runs the gateway and its stand-ins; employees are on another
# host (or subnet) and reach only the identity proxy on PROXY_PORT; security groups do the isolation.
KIT=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
WORK=${WORK:-$KIT/work}
MODE=${MODE:-local}
GW_IMAGE=${GW_IMAGE:-agentsec-stg:0.15.0}            # e.g. ghcr.io/dustystudy/ai-agent-security-toolkit@sha256:...
HELPER_IMAGE=${HELPER_IMAGE:-$GW_IMAGE}             # any image with the gateway extras (python, mcp, uvicorn)
PROXY_PORT=${PROXY_PORT:-8080}
if [ "$MODE" = aws ]; then
  # Publish only on the host's private address (the one security groups govern), never 0.0.0.0.
  BIND_ADDR=${BIND_ADDR:-$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}' || true)}
  PORT_MODEL_A=9441; PORT_MODEL_B=9442; PORT_ROGUE=9443; PORT_MCP=9444; PORT_SIEM=9445
else
  PORT_MODEL_A=8443; PORT_MODEL_B=8443; PORT_ROGUE=8443; PORT_MCP=8443; PORT_SIEM=8443
fi
export BIND_ADDR KIT WORK MODE GW_IMAGE HELPER_IMAGE PROXY_PORT PORT_MODEL_A PORT_MODEL_B PORT_ROGUE PORT_MCP PORT_SIEM
