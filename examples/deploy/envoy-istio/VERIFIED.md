# Verified run

What was run, by whom, and what came back. Nothing below is edited except as noted.

* Date: 2026-12-20, Windows 11 host, Docker Engine 29.10.2 (Docker Desktop).
* Envoy: `envoyproxy/envoy:v1.39-latest`, which reported `1.39.6/Clean/RELEASE/BoringSSL`.
* PDP: `agentsec pdp serve` 0.26.0, installed with `pip install ".[pdp]"` from this checkout
  (`Dockerfile.pdp`), policy `policy.yaml`, `--envoy-identity-header x-agentsec-identity`.
* The token was a fresh `secrets.token_urlsafe(32)` exported as `AGENTSEC_PDP_TOKEN`; it never
  appears in the output (curl does not send it, Envoy adds it on the way to the PDP).
* The 250-character `query` in the fourth request is printed in full, as sent.

## 1. Config validation

```
$ docker run --rm -e AGENTSEC_PDP_TOKEN=validate-only \
    -v ./envoy.yaml:/etc/envoy/envoy.yaml:ro envoyproxy/envoy:v1.39-latest \
    --mode validate -c /etc/envoy/envoy.yaml
...
configuration '/etc/envoy/envoy.yaml' OK
```

## 2. Requests through Envoy

```
$ export AGENTSEC_PDP_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
$ docker compose up --build -d
$ bash verify.sh

### tools/call lookup (declared in the policy): expect 200, upstream reached
$ curl -s -i -X POST http://127.0.0.1:8080/mcp -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup","arguments":{"query":"q3 ops report"}}}'
HTTP/1.1 200 OK
content-type: application/json
{"upstream": "reached", "method": "POST", "path": "/mcp", "headers": {"host": "127.0.0.1:8080", "user-agent": "curl/8.21.0", "accept": "*/*", "content-type": "application/json", "content-length": "111", "x-forwarded-proto": "http", "x-request-id": "63e76620-4aaf-43bd-b904-253066b22349", "x-agentsec-identity": "demo-run-1", "x-agentsec-decision": "allow", "x-envoy-expected-rq-timeout-ms": "15000"}, "body": "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"lookup\",\"arguments\":{\"query\":\"q3 ops report\"}}}"}

### tools/call rm_rf (not in the policy): expect 403 tool.undeclared
$ curl -s -i -X POST http://127.0.0.1:8080/mcp -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"rm_rf","arguments":{"path":"/"}}}'
HTTP/1.1 403 Forbidden
content-type: application/json
{"remediation": "Add the tool to the PDP policy if the agent should use it.", "action": "block", "reason_code": "tool.undeclared", "risk": 1.0, "reasons": ["tool not in policy (default deny)"]}

### tools/call deploy (needs approval, Envoy has nobody to ask): expect 403
$ curl -s -i -X POST http://127.0.0.1:8080/mcp -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"deploy","arguments":{"service":"api"}}}'
HTTP/1.1 403 Forbidden
content-type: application/json
{"remediation": "A person must approve this call.", "action": "ask", "reason_code": "tool.approval_required", "risk": 0.7, "reasons": ["policy requires human approval"]}

### tools/call lookup with an argument over max_length: expect 403 tool.args_denied
$ curl -s -i -X POST http://127.0.0.1:8080/mcp -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"lookup","arguments":{"query":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}'
HTTP/1.1 403 Forbidden
content-type: application/json
{"remediation": "Change the arguments to fit the policy's argument rules.", "action": "block", "reason_code": "tool.args_denied", "risk": 1.0, "reasons": ["argument 'query': longer than 200 characters"]}

### tools/list (no tool call to check): expect 200
$ curl -s -i -X POST http://127.0.0.1:8080/mcp -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":5,"method":"tools/list"}'
HTTP/1.1 200 OK
content-type: application/json
{"upstream": "reached", "method": "POST", "path": "/mcp", "headers": {"host": "127.0.0.1:8080", "user-agent": "curl/8.21.0", "accept": "*/*", "content-type": "application/json", "content-length": "46", "x-forwarded-proto": "http", "x-request-id": "03c7f7ca-4cb7-4020-ac40-7b2a421ff933", "x-agentsec-identity": "demo-run-1", "x-agentsec-decision": "allow", "x-envoy-expected-rq-timeout-ms": "15000"}, "body": "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/list\"}"}

### not JSON-RPC: expect 403 pdp.bad_request
$ curl -s -i -X POST http://127.0.0.1:8080/mcp -H 'content-type: application/json' -d '[5]'
HTTP/1.1 403 Forbidden
content-type: application/json
{"remediation": "Fix the request to match the PDP's OpenAPI spec.", "action": "block", "reason_code": "pdp.bad_request", "risk": 1.0, "reasons": ["not a JSON-RPC message"]}

### PDP itself, no token (what a client bypassing Envoy sees): expect 401
401 {"remediation": "", "action": "block", "reason_code": "pdp.unauthorized", "risk": 1.0, "reasons": ["missing or unknown x-agentsec-pdp-token"]}
```

Reading it: a declared tool and `tools/list` reach the upstream (the echo shows the
`x-agentsec-decision: allow` header Envoy copied from the PDP's answer, and the identity header
Envoy set); an undeclared tool, a tool needing approval, an argument over its limit and a body
that is not JSON-RPC are answered 403 by Envoy with the PDP's JSON body and never reach the
upstream; a call to the PDP without the token is 401.

## 3. The PDP's own audit log of those requests

`docker compose exec pdp sh -c 'wc -l < /var/lib/agentsec-pdp/audit.jsonl'` printed `12`: one
`tool_request`, one `tool_decision` and one `pdp_decision` for each of the four `tools/call`
requests (`grep -o '"event":"[a-z_]*"' ... | sort | uniq -c` showed 4 of each). `tools/list` and
the non-JSON-RPC body write none. The last record, in full:

```
{"actor":"envoy","data":{"action":"block","check":"tool-call","reason_code":"tool.args_denied","risk":1.0,"would_block":false},"event":"pdp_decision","hash":"d810bdb40ee8a6a5ab3d2c956cf4a536cdedcd17010fd6787a1ec5fd99282934","prev_hash":"58bd538429c2cf63c0ffb84abd6b9ccc076b6685bc323b07503e3f431fbc0b6f","seq":11,"session_id":"a2e1108d8ba44d6ab791fcb1b5a40f7a","ts":"2026-12-20T06:56:27.064316+00:00"}
```

## Rerun with the hardened docker-compose.yml (2026-12-20)

Re-run after read_only, cap_drop ALL, no-new-privileges and tmpfs were added to the pdp and upstream services. `docker compose up --build -d` then `bash verify.sh`: all seven requests gave the same results as above (lookup 200, tools/list 200, rm_rf 403 tool.undeclared, deploy 403 tool.approval_required, long argument 403 tool.args_denied, non-JSON-RPC 403 pdp.bad_request, PDP without token 401). Containers removed afterwards.

## Rerun on Envoy 1.40 (2026-12-29)

Re-run on `envoyproxy/envoy:v1.40-latest` at the digest in `docker-compose.yml`, which reported `1.40.2/Clean/RELEASE/BoringSSL`, with the PDP built from this checkout. The config validates and all seven requests gave the same results as above. The PDP had stopped starting because it could not write its audit chain key to the read-only home; `AGENTSEC_STATE_DIR` now points at the state tmpfs. Containers removed afterwards.
