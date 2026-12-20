#!/usr/bin/env bash
# Sends requests through Envoy (localhost:8080) and prints the status, the headers that
# matter and the body of each. Run after `docker compose up --build -d`.
set -u
URL=${URL:-http://127.0.0.1:8080/mcp}
call() {
  local title=$1 body=$2
  echo
  echo "### $title"
  echo "\$ curl -s -i -X POST $URL -H 'content-type: application/json' -d '$body'"
  curl -s -i -X POST "$URL" -H 'content-type: application/json' -d "$body" \
    | tr -d '\r' | grep -iE '^(HTTP/|x-agentsec-|content-type|\{)' || true
}
call "tools/call lookup (declared in the policy): expect 200, upstream reached" \
  '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup","arguments":{"query":"q3 ops report"}}}'
call "tools/call rm_rf (not in the policy): expect 403 tool.undeclared" \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"rm_rf","arguments":{"path":"/"}}}'
call "tools/call deploy (needs approval, Envoy has nobody to ask): expect 403" \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"deploy","arguments":{"service":"api"}}}'
call "tools/call lookup with an argument over max_length: expect 403 tool.args_denied" \
  "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"lookup\",\"arguments\":{\"query\":\"$(printf 'a%.0s' $(seq 1 250))\"}}}"
call "tools/list (no tool call to check): expect 200" \
  '{"jsonrpc":"2.0","id":5,"method":"tools/list"}'
call "not JSON-RPC: expect 403 pdp.bad_request" '[5]'
echo
echo "### PDP itself, no token (what a client bypassing Envoy sees): expect 401"
docker compose exec -T pdp python - <<'PY'
import urllib.error
import urllib.request

req = urllib.request.Request(
    "http://127.0.0.1:8787/envoy/ext_authz/mcp", data=b"{}", method="POST"
)
try:
    urllib.request.urlopen(req)
except urllib.error.HTTPError as e:
    print(e.code, e.read().decode())
PY
