# Start here: platform or gateway operator

You run shared infrastructure that many agents and apps use, and you want one place to set policy and one audit trail.

## Pick a shape

| You want | Use | Status in 1.0 |
|---|---|---|
| Agents in any language ask one service whether a tool call is allowed | The policy decision point (PDP): `agentsec pdp serve`, with TypeScript, Go and Java SDKs and an Envoy `ext_authz` route. [PDP.md](../PDP.md) | Stable |
| Apps change only their `base_url`; you screen every model and MCP call | The gateway: `agentsec serve`. [GATEWAY.md](../GATEWAY.md) | **Preview**; the "Frozen keys" are stable |
| You already run LiteLLM | The LiteLLM guardrail. [LITELLM.md](../LITELLM.md) | Preview |

The gateway takes identity from your identity-aware proxy (oauth2-proxy, Cloudflare Access, IAP, Pomerium or mTLS). It does not sign users in. Without a proxy in front, it is not safe to expose.

Several agents sharing one taint state across processes or hosts: [MULTI_AGENT.md](../MULTI_AGENT.md). State that survives restarts and is shared between replicas (SQLite, Redis), plus PDP tenants and quotas: [STATE.md](../STATE.md).

## Deploy

- Container image and Helm charts for the gateway and the PDP are under `deploy/helm`. Release images and artifacts are signed with cosign (keyless); verify them before you deploy.
- Run more than one replica only with the shared state store configured: [GATEWAY.md#running-more-than-one-replica](../GATEWAY.md#running-more-than-one-replica).
- Production checklist: [PRODUCTION.md](../PRODUCTION.md). Metrics, Grafana and alert examples are in the gateway guide.

## Know the limits

The gateway controls what reaches and leaves the model, not what the client runs, and enforcement depends on blocking direct access to upstream models and MCP servers ([how to check](../GATEWAY.md#check-that-nothing-can-go-around-the-gateway)).
