# agentsec PDP behind Envoy and Istio

Puts the agentsec policy decision point in front of an MCP (JSON-RPC over HTTP) server with
Envoy's HTTP `ext_authz` filter. Envoy forwards each request's method, path and body to
`/envoy/ext_authz/<path>` on the PDP; the PDP checks every `tools/call` in it and answers 200
(allow) or 403 (deny). The contract is in [`docs/PDP.md`](../../../docs/PDP.md#envoy-ext_authz)
and `src/agentsec/pdp/openapi.yaml`; this example follows it exactly:

| Item | Value |
|---|---|
| Endpoint | `POST /envoy/ext_authz/<original path>` (or GET, HEAD, PUT, PATCH, DELETE, OPTIONS; body-less GET/HEAD/DELETE/OPTIONS are allowed, any other method is 403) |
| Caller token | header `x-agentsec-pdp-token`, set by Envoy's `headers_to_add` (not `Authorization`) |
| Identity | header named by `--envoy-identity-header` (here `x-agentsec-identity`); a `tools/call` is 403 without it |
| Content type | the client's `content-type`, forwarded: 403 unless it is JSON with no charset or `utf-8`. `content-encoding`: 403 when set |
| Allow | 200, `{"action":"allow",...}`; `x-agentsec-decision` (and `x-agentsec-credential` with a signing key) go upstream |
| Deny | 403 with the PDP's JSON (`action`, `reason_code`, `reasons`); `ask` is 403 too, Envoy has nobody to ask |
| Failure | PDP unreachable or slow: `failure_mode_allow: false` denies |

## Envoy + docker compose (run and verified)

```bash
cd examples/deploy/envoy-istio
export AGENTSEC_PDP_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
docker compose up --build -d      # PDP built from this checkout, Envoy, a stand-in upstream
bash verify.sh                    # allow, deny and refusal requests through :8080
docker compose down -v
```

* `envoy.yaml` validates with
  `docker run --rm -e AGENTSEC_PDP_TOKEN=x -v ./envoy.yaml:/etc/envoy/envoy.yaml:ro envoyproxy/envoy:v1.39-latest@sha256:1fde8efee875e4e4f6a39a90fe49d9338e1caacce5762034ef9fb4bbb9ad6aed --mode validate -c /etc/envoy/envoy.yaml`.
* `VERIFIED.md` is the transcript of an actual run: config validation, an allowed `tools/call`,
  four refusals (undeclared tool, approval needed, argument over its limit, not JSON-RPC), and the
  PDP's 401 without the token. It predates the digest-pinned images.
* The demo sets `x-agentsec-identity: demo-run-1` for every client with Envoy's
  `header_mutation` filter, so all clients share one taint and limit state. That is for the demo
  only. In production set it from the client's authenticated identity and require that
  authentication on the route, as `docs/PDP.md` describes.
* The upstream (`upstream.py`) just echoes what it receives. It is not an MCP server.
* `--allow-plain-http` is used because Envoy reaches the PDP over the private compose network.
  Anywhere else, give the PDP a certificate (`--tls-cert`, `--tls-key`, optionally `--client-ca`)
  and use an `https` `server_uri`.

## Istio (not run)

`istio/extension-provider.yaml` registers the PDP as an `envoyExtAuthzHttp` provider and
`istio/mcp-authorization.yaml` applies it to the MCP server's pods with an
`AuthorizationPolicy` of `action: CUSTOM`, plus a `RequestAuthentication` that copies a JWT claim
into `x-agentsec-identity`, a policy that refuses requests without a JWT, and a sample PDP
Deployment and Service.

**These were not applied to a cluster: there was none.** They were checked for YAML syntax only
(`python -c "import yaml; list(yaml.safe_load_all(open(f)))"`), and their field names were
checked against the Istio reference (`MeshConfig.ExtensionProvider.envoyExtAuthzHttp`,
`RequestAuthentication` `outputClaimToHeaders`, `AuthorizationPolicy` `CUSTOM`). Expect to adjust
issuer, namespaces, image and selectors, and test on a non-production mesh first.

Known limits to read before using them:

* `includeAdditionalHeadersInCheck` takes a fixed value, so the PDP token sits in the mesh
  config (the `istio` ConfigMap), not in a Secret. Treat that ConfigMap as holding a credential
  (restrict who can read it), give the PDP its own token for Istio, and rotate it. Keeping the
  token out of the mesh config needs an `EnvoyFilter` or a proxy of your own in front of the PDP.
* The `CUSTOM` policy sends every request to the PDP (`rules: [{}]`). Do not narrow it to the
  MCP path: the server may answer the same calls on a path the rule does not list. Exempt a
  health check by its exact path with `notPaths`.
* `outputClaimToHeaders` is marked experimental in Istio, and only copies string, int and bool
  claims.
* The PDP keeps state in files: one replica per state directory (`docs/PDP.md`, "Limits").
