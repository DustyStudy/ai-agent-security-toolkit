# Gateway staging rehearsal kit

Runs the five controls in [docs/PRODUCTION.md, "Gateway acceptance before employee rollout"](../../docs/PRODUCTION.md#gateway-acceptance-before-employee-rollout) against a gateway image, with stand-ins for everything around it. It's a rehearsal: it does **not** replace the acceptance run against a deployment's real IdP, network and log pipeline. Results from 2026-11-28 are in `RELEASE_CHECKLIST.md`, R20a.

Stand-ins (all in `helpers/`, all throwaway): an identity proxy that maps a cookie `sso=<user>` to `X-Auth-Request-*` from `work/idp/users.json` (the "IdP"), two OpenAI-compatible model stubs and an MCP server (`tickets`) behind a throwaway internal CA, a model stub behind an untrusted CA, and an HTTPS SIEM collector. The bundle has two groups (`ml-platform`, `support`) with different models and tools.

```bash
export GW_IMAGE=ghcr.io/dustystudy/ai-agent-security-toolkit@sha256:<digest>   # or a local build
./setup.sh                    # CA, keys, signed bundles rev 1 and 2, gateway.yaml -> ./work
./up.sh bundle-v1             # stand-ins, proxy, gateway (read-only, no capabilities)
./client.sh identity; ./client.sh network; ./client.sh tools; ./client.sh secrets
./client.sh mint              # erin mints an access token
# remove erin from work/idp/users.json, then:
./client.sh after-idp-removal
echo '{"disabled_users": ["Erin@STG.example"]}' | docker exec -i stg-gateway agentsec token offboard \
  --config /etc/agentsec/gateway.yaml --ledger /var/lib/agentsec/offboard.db --events -
./client.sh after-offboard
# audit: docker cp stg-gateway:/var/lib/agentsec/audit.jsonl ., keep a checkpoint {seq, hash} of the
# last record off the host, compare request ids with work/log/siem.jsonl, `agentsec audit verify --checkpoint`
# rollback: GW_IMAGE=<older> ./up.sh bundle-v1 gw-only; ./client.sh smoke; then bundle-v2 (accepted) and bundle-v1 (refused)
./down.sh
```

Each check prints one JSON line with `"pass"`. `MODE=local` (default) puts employees and backends on two internal Docker networks on one host. `MODE=aws` publishes the proxy on 8080 and the stand-ins on 9441-9445 of the gateway host, on its private address only (`BIND_ADDR`, by default the source address of its default route; the gateway reaches the stand-ins there too), and expects the employee checks to run on another host: set `PROXY_URL`, `DIRECT_URL` and `UPSTREAM_URLS` there, and let security groups do the isolation. As a control, run the network checks on the gateway host itself against its private IP, not `127.0.0.1`: `client.sh` runs in a container, where `127.0.0.1` is the container, so a loopback control reaches nothing and cannot fail.
