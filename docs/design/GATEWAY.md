# Design: agentsec gateway

Status: phases 1 and 2 implemented in 0.6.0, phase 3 (MCP gateway) in 0.7.0, the container image in 0.8.0 (published from 0.8.1); all in preview. Data-loss prevention, egress blocklist feeds and SIEM feeds shipped after that and are not described here. **0.26.0 removed the gateway's own identity features** (SAML sign-in, SCIM provisioning, OIDC bearer tokens, access tokens, offboarding, session revocation, the admin dashboard): sign-in, MFA, provisioning and revocation belong to the identity-aware proxy or IdP in front, and the gateway only verifies who that proxy says the user is. It also added shared state in Redis for several replicas, and a Helm chart. Where those parts of this design record differ, [docs/GATEWAY.md](../GATEWAY.md) is right. Owner: TBD.

## Problem

agentsec is a library, so it only protects an app if that app's team wires it in correctly. In a company running local models (Ollama, vLLM, LM Studio), the security team cannot enforce a library. They need one chokepoint that every model call and every sanctioned MCP tool call goes through, with identity, policy and audit they control.

The gateway is that chokepoint. It is mostly a composition of components that already exist: `ToolGuard`, `AgentMiddleware`, `OutputGuard`, `AuditLogger`, `CefSink` and `GuardedMCPClient`, run as a service.

## The hard limit

**The gateway controls what reaches and leaves the model. It cannot control what the client executes.** A tool call the gateway strips never reaches the client. But a client can run any tool it likes, parse tool calls out of plain text, read the model's answer and act on it, or skip the gateway entirely if the network allows it. The model gateway therefore:

- bounds what an *injected model* can ask a well-behaved client to do, and what secrets or exfiltration links it can return;
- gives security a central audit trail and policy for every model call;
- does **not** sandbox the client, and does not replace `ToolGuard` inside agents that run tools.

The MCP gateway is stronger. There the gateway is the one executing the tool call (against the upstream MCP server), so its policy really is enforced, as long as the upstream servers can only be reached through it.

Both guarantees depend on the network. The gateway is a control only if model servers and upstream MCP servers accept connections from the gateway and nothing else. Ollama has no authentication and binds to all interfaces when `OLLAMA_HOST=0.0.0.0` is set. That isolation is a deployment requirement, not an optional extra.

## Goals

1. `agentsec serve`: an OpenAI-compatible `/v1/chat/completions` proxy (streaming and `tool_calls` included) in front of local model servers.
2. A single sanctioned MCP endpoint in front of approved upstream MCP servers, for Claude Code, Cursor and Continue.
3. Per-user identity from an identity-aware proxy in front (SSO happens there), recorded in every audit record, with policy per group.
4. Signed policy bundles, hot reload, the policy revision in every audit record, and a monitor (dry-run) mode.
5. Operable: SIEM feed, metrics, health checks, a container image, TLS, and failure behaviour defined for every failure mode.

## Non-goals

- Controlling client-side execution (see above).
- Legacy `/v1/completions`, `/v1/embeddings` and the Responses API in the MVP. Unrouted paths return 404.
- A full API gateway (billing, quotas by cost, caching responses, load balancing across a model fleet).
- Synchronous human approval inside the model path. A tool that needs approval is **denied** at the gateway (see open questions).
- Model routing chosen by the client. Upstreams are configured by the operator and a client never supplies a URL. They are usually internal endpoints; a third-party hosted provider is allowed, with `outbound.on_secret: block` recommended (see docs/GATEWAY.md).
- MCP resources, prompts and sampling in the MVP. Only `tools/list` and `tools/call` are proxied, matching `GuardedMCPClient`, which deliberately forwards nothing else.

## Threat model of the gateway itself

The gateway sees every prompt, holds upstream credentials and decides policy, so it becomes a high-value target.

| Threat | Mitigation |
|---|---|
| **Auth bypass** (missing/forged identity, `alg: none`, HS256 signed with the RSA public key, wrong `iss`/`aud`, expired assertion) | Every route except `GET /healthz` requires authentication. In `proxy_jwt` mode only an allowlist of asymmetric algorithms is accepted (RS256, ES256 by default); `iss`, `aud`, `exp` and `iat` are required, with at most 300 s of clock skew. The JWKS comes only from the configured URL (https), at most one fetch a minute, and at most 8 verifications run at once. |
| **Identity header spoofing** (client sends `X-Forwarded-User` itself) | `header` is the default `identity.mode`. The headers count only when the TCP peer is loopback, which means a proxy sidecar in the same pod, host or network namespace; any other peer gets 401. With `mtls`, only a connection whose client certificate (from the configured CA) has one CN on `allowed_cns` may send them. A request with the header repeated is rejected. With `proxy_jwt`, plain identity headers are ignored and are a config error. The modes are exclusive: there is one identity source per listener. |
| **Fail-open auth, public-route confusion** (the bug classes behind the 2026 AI-gateway CVEs: a rejected credential or a failing verifier treated as anonymous, `/mcp?.well-known` or `/healthz/../mcp` matched as a public route) | Identity is established before routing and every failure raises: there is no anonymous identity. Routes are matched as exact paths, and only `GET /healthz` is public. Pinned by `tests/test_gateway_bypass_regressions.py`. |
| **Request smuggling / desync** (CL+TE, duplicate `Content-Length`) | One strict HTTP/1.1 parser (h11 via the ASGI server), which refuses differing `Content-Length` values and repeated `Transfer-Encoding`. A request with both `Transfer-Encoding` and `Content-Length` gets 400 and the connection is closed, before any route. A folded header line (obs-fold) gets 400 too, on the main listener: h11 would join it to the header before it, which may be the proxy's own identity header. The admin listener, which reads no identity, joins it. The gateway never forwards raw bytes: it parses the JSON body and **builds a new upstream request** from an allowlist of fields, and drops hop-by-hop headers and the client's `Authorization`. |
| **SSRF through the gateway** (client-chosen upstream) | The `model` field selects an entry from `upstreams` by exact name. No URL or host from the client is ever used. An unknown model returns 404. |
| **Sensitive data at rest in logs** | `log_content: false` by default (unlike the library default), so long prompt and response fields are stored as SHA-256 and length. `redact: true` always on. Audit storage gets its own access controls; it holds sensitive data either way. |
| **Log injection into SIEM** | Existing `CefSink` escaping and bounds. |
| **Audit stream sniffed or forged in transit** | SIEM shipping over TLS syslog (RFC 5425) or HTTPS; plaintext `udp://`, `tcp://` and `http://` are accepted only to a loopback IP address (a local relay) and rejected at config load for anything else. The local hash-chained file stays the evidence of record. |
| **DoS** (huge bodies, long contexts, slowloris, many streams) | Body limit (default 1 MiB), header and time limits, `max_tokens` cap, per-user concurrency and request-rate limits, `InjectionScanner(max_scan_chars=...)`, an upstream timeout, a deadline on sending a holdback stream (twice the upstream timeout), and, in holdback mode, closing the upstream connection when the client disconnects (a buffered call is not cancelled by a disconnect). |
| **Policy tampering or rollback** | Bundles are Ed25519-signed and carry a monotonic `revision`; an older revision is refused. The public key is the only trust anchor in config. |
| **Confused deputy on MCP** (the gateway's upstream credentials used on behalf of any user) | Per-group tool policy is evaluated before every upstream call; audit records name the user. Upstream credentials come from secret references, never from config literals. |
| **DNS rebinding and cross-site requests** (a web page reaches a loopback listener through a hostname it re-points, or posts cross-site) | Both listeners check `Origin` and `Host` before routing and authentication. Any `Origin` outside `listen.allowed_origins` (default empty) is refused. `Host` must be a loopback name on a loopback bind and on the admin listener, or one of `listen.allowed_hosts`. A non-loopback bind requires that list. `/healthz` on the main listener is exempt. |
| **Indirect injection or secrets in an MCP tool result** | The result is scanned (text blocks, resource text, `structuredContent`, `_meta`) before the client sees it; a flagged result is withheld or spotlighted per group, secrets are redacted, and an oversized, binary or unreadable result is withheld. A heuristic scan, so taint still applies to every result. |
| **MCP rug pull** (an approved upstream changes a tool's description or schema after review) | Signed or configured `ToolPins` per upstream; `mcp.require_pins: true` refuses to start, or to reload a bundle, with an unpinned upstream. Without pins the gateway pins each tool in memory on first listing (trust on first use, until restart), names the unpinned upstreams in `gateway_start`, and blocks a later change like a pin mismatch. |
| **Admin surface exposure** | Metrics and readiness are on a separate admin listener bound to `127.0.0.1`. There is no remote admin API; reload uses a signal or a file watch. |
| **Gateway compromise** | Non-root, read-only filesystem container; no shell needed at runtime; egress only to upstreams, the proxy's JWKS (`proxy_jwt` mode), Redis (`shared_state`) and the SIEM. The audit file is append-only storage outside the container (PRODUCTION.md applies). |

## Architecture

```
 client (app / IDE)            agentsec gateway                              upstreams
 ─────────────────  HTTPS   ┌─────────────────────────────────────────┐
  POST /v1/chat/... ───────►│ 1 authn (header | proxy JWT | mTLS)     │
                            │ 2 resolve group -> PolicySet (rev N)    │
                            │ 3 rate/concurrency limits               │
                            │ 4 parse + rebuild request (allowlist)   │
                            │ 5 filter request `tools` to policy      │
                            │ 6 screen_input on user/tool messages    │──► Ollama / vLLM
                            │ 7 upstream call (stream or not)         │◄── (gateway-only network)
                            │ 8 tool_calls -> ToolGuard.authorize     │
                            │   strip denied calls                    │
                            │ 9 content -> OutputGuard.process        │
                            │10 audit every step (user, group, rev)   │
  ◄──────────────────────── │                                         │
  POST /mcp ───────────────►│ MCP server facade -> GuardedMCPClient   │──► MCP server A
                            │   taint and listing per user            │──► MCP server B
                            └──────────────┬──────────────────────────┘
                                           ▼
                              TeeSink(FileSink, CefSink -> SIEM)
```

### Model request flow, in detail

1. **Authenticate**, then map groups to a `PolicySet` (tool policy, output-guard config, scanner config, limits). Order is explicit: the first matching `group_policies` entry wins, and no match means 403.
2. **Rebuild the request.** Forward only allowlisted fields (`model`, `messages`, `tools`, `tool_choice`, `stream`, `stream_options`, `temperature`, `top_p`, `max_tokens`, `stop`, `seed`, `response_format`). Unknown fields are dropped and counted. `n > 1` is rejected in the MVP, so there is one choice to validate.
3. **Filter declared tools.** Tools in the request's `tools` array that the policy does not allow are removed, so the model never sees them. A `tool_choice` naming a removed tool returns 400. Tool definitions are also run through `scan_tool_definitions`, which flags poisoned descriptions supplied by the client.
4. **Screen input.** The API is stateless, so the client resends the whole history on every turn. `role: tool` messages are tool results and count as untrusted: they are scanned, optionally spotlighted, and they taint the request. User messages are scanned. The whole history is rescanned on every turn: a per-message scan cache (an LRU by message hash) was designed and is not built.
5. **Taint is per request, not sticky per user.** A request that contains tool results is evaluated as tainted, so side-effecting tool calls in the response are denied. A sticky per-user taint would lock a user out for the life of the process after a single RAG call. Limitation: a client that puts tool output into a `user` message evades this. The taint protects against an injected model, not against a dishonest client.
6. **Tool calls in the response.** Each `tool_calls` entry is parsed with the adapters' existing parser (`_openai_call`, to be made public), then passed to `ToolGuard.authorize` with the request's session. That covers the allowlist, argument rules (path roots, URL/SSRF/DNS), rate limits and taint. Denied calls are removed. If every call is removed, `finish_reason` becomes `stop` and the assistant content gets a fixed notice ("A tool call was withheld by policy"). Policy reason strings are not passed back to the client, so they cannot leak policy detail. `require_approval` is treated as deny.
7. **Content** goes through `OutputGuard.process`: block, redact or warn as configured.

Limitation: models that emit tool calls as JSON in `content` instead of native `tool_calls` (common with small local models) are not recognised as tool calls. The client may still parse and run them. Optional `BlockedPatternValidator` rules can catch known formats; this is heuristic.

### Streaming (SSE)

`tool_calls` arguments arrive as fragments. **Tool-call deltas are always buffered** until the call's arguments are complete and valid JSON (that is, until `finish_reason`), then evaluated and released or dropped. Arguments are small, so the cost is low.

Content has two modes, set per policy (`stream_mode` accepts only `buffer` and `holdback`; a third `passthrough` mode that validates only at the end was considered and not built):

| Mode | Behaviour | Guarantee | Cost |
|---|---|---|---|
| `buffer` (**default**) | Collect the whole response, validate, then send it as SSE chunks | Same as non-streaming | Time to first token equals the full generation time |
| `holdback` | Release text only once it is more than `holdback_chars` (default 256) behind the generation head. Also hold everything after an unclosed `[`, `![`, `<`, backtick or code fence. Run validators over the held window plus the released tail on each chunk | Secrets and links shorter than the window are redacted before release | Adds ~window of latency; validators run repeatedly (bounded by window size) |

What happens to a secret mid-stream:

- In `holdback`, a 40-character token split across chunks is still inside the window when its last character arrives, so it is redacted before release. A secret longer than the window, or a violation that needs the whole text (`JsonSchemaValidator`, `MaxLengthValidator`), cannot be caught that way.
- In every streaming mode the full text is validated once more at the end. If that finds something already released, the gateway cannot take it back. It ends the stream with an error event, sends no `[DONE]`, and writes a high-severity `gateway_output_violation_after_delivery` audit record. Clients should not treat an unterminated stream as complete, but some will display partial text anyway.
- `holdback` is therefore opt-in per group, and the startup log says which groups use it.

## Component reuse map

| Need | Existing component | Change needed |
|---|---|---|
| Tool-call decision on responses | `ToolGuard.authorize` / `aauthorize` | None |
| Parse OpenAI `tool_calls` | `sandbox.adapters._openai_call` | Make public |
| Input screening, spotlighting, taint | `AgentMiddleware.screen_input`, `InjectionScanner`, `spotlight` | None (a gateway-side scan cache was planned and is not built) |
| Output validation/redaction | `OutputGuard.default(...)`, validators, `redact_text` | Add an incremental `holdback` driver around `process` (gateway side) |
| Client-declared tool scan | `integrations.mcp.scan_tool_definitions` | None |
| MCP upstream enforcement | `GuardedMCPClient`, `ToolPins` | None to the class; new server facade |
| Audit + SIEM | `AuditLogger`, `FileSink`, `TeeSink`, `CefSink` | Add `user`, `groups`, `policy_rev`, `request_id` fields (extra `**data` already supports this; `actor` = user) |
| Per-user limits | `Session` counters | **New**: time-windowed limits; `Session` limits are per session lifetime, which is wrong for a long-lived per-user session. Split counters from taint so a per-request taint can share per-user counters |
| Policy loading | `Policy.from_dict` (strict) | Wrapped by bundle verification |
| Policy CI | `agentsec policy validate/check` | Accept bundles |
| Testing | fuzzer, `HttpTarget`, `OllamaTarget` | **New** `OpenAICompatTarget` |

New code: the HTTP/ASGI app, authentication, bundle verification and reload, the SSE driver, the MCP server facade, metrics, and the CLI commands. This needs optional extras, so the base install keeps its two dependencies: `[gateway]` (an ASGI server and a JWT library with `cryptography`), plus `[mcp]` for the MCP endpoint and `[redis]` for shared state across replicas.

## Config schema

The shipped schema is in [examples/gateway.yaml](../../examples/gateway.yaml) and [examples/bundle/manifest.yaml](../../examples/bundle/manifest.yaml), and [docs/GATEWAY.md](../GATEWAY.md) describes every key. Check a config with `agentsec serve --config gateway.yaml --check`, and a bundle with `agentsec bundle verify`. The loader is strict: an unknown key is an error, like `Policy.from_dict`.

The YAML sketch that stood here in the original design used keys that were renamed or never built, so it was removed. The decisions it recorded still hold:

- **Listener.** `listen` has `host`, `port`, `tls` (`cert_file`, `key_file`), `tls_terminated_by_proxy`, `allowed_hosts`, `allowed_origins` and `allowed_clients`. A non-loopback host needs `tls` or `tls_terminated_by_proxy: true`. The admin listener is the separate `admin` section.
- **Identity.** One source per listener. `identity.mode` is `header` (the default: `user_header` and `groups_header` count from a loopback peer only), `proxy_jwt` (a `proxy_jwt` section with `header`, `issuer`, `audience`, `jwks_url`, `algorithms`, `user_claim`, `groups_claim`, `jwks_cache_s`, `leeway_s`) or `mtls` (an `mtls` section with `ca_file` and `allowed_cns`, which needs `listen.tls`). `allowed_groups` applies in every mode. Removed in 0.26.0: `oidc` and `trusted_header` modes, `trusted_proxies`, `allowed_domains`, `block_personal_domains`, and the `tokens`, `saml` and `scim` sections.
- **Upstreams.** `upstreams` is a map by name with `url`, `model`, `api_key` and `outbound`. `mcp_upstreams` entries have `url`, `auth` or `token_exchange`, and `pins`. Credentials (`api_key`, `auth`, `client_secret`) are given as `env:NAME` or `file:/path` references; literals are rejected.
- **Policy.** `policy:` is one tool-policy file whose SHA-256 is `policy_rev`. A signed bundle is the `bundle` section instead: `dir`, `public_key_file`, `min_revision`, `reload_interval_s` and `state_file`.
- **Audit.** `audit` has `file`, `log_content`, `cef_file` and `siem`. `{replica_id}` in `file` gives each replica its own chain.
- **Shared state.** `shared_state` has `redis` (an `env:` or `file:` reference to a redis URL), `key_prefix`, `replica_id` and `lease_s`.

The bundle is `manifest.yaml` plus files, with a detached signature over the manifest, which lists the SHA-256 of every file. The manifest keys are `revision` (monotonic; a rollback is refused), `created`, `expires`, `group_policies` (first match wins; no match is a 403) and `mcp_pins`. Each `group_policies` entry allows `group`, `tools`, `mode` (`enforce` or `monitor`), `models`, `output`, `input`, `mcp` and `dlp`. `mcp` is a list of upstream names the group may reach, not a map of tool lists. There is no per-group scanner or rate setting: limits are global, under `limits`.

## API surface

| Endpoint | Listener | Notes |
|---|---|---|
| `POST /v1/chat/completions` | main | `stream` true/false; errors use the OpenAI error JSON shape |
| `GET /v1/models` | main | Only models the caller's group may use |
| `POST`/`DELETE /mcp` | main | MCP streamable HTTP. Tools are namespaced `upstream__tool`; policy keys use the namespaced name. `GET /mcp` returns 405 (no server-initiated streams) |
| `GET /healthz` | main + admin | Liveness, unauthenticated, no detail |
| `GET /readyz` | admin | Policy loaded and unexpired, audit file writable, replica lease held (with `shared_state`). Reports `replica_id`. Upstreams are not probed |
| `GET /metrics` | admin | Prometheus text |

[docs/GATEWAY.md](../GATEWAY.md) is the reference for each route.

CLI: `agentsec serve --config gateway.yaml [--check]`, `agentsec bundle sign|verify`, `agentsec probe-isolation`, `agentsec egress ...`, and `agentsec dlp hash`. Signing keys should live in a KMS or HSM; today `--key` takes `env:NAME` or `file:/path` (a KMS or HSM reference is open question 4). Never a plaintext key file in the repo.

## Identity and session state

- **User key** = the `user_claim` value (default `email`) in `proxy_jwt` mode, or the `user_header` value in `header` and `mtls` modes. `iss` is not part of it. It goes in every audit record as `actor`, along with `groups`, `policy_rev`, `request_id` and `mode`. The gateway keeps no user store and issues nothing: removing a user is done at the proxy or IdP.
- **Model path**: per-user limits (in memory, or in Redis with `shared_state`), plus a per-request `Session` for taint.
- **MCP path**: taint, data-flow records, call counts and listing state are kept per user, shared by all that user's sessions and upstreams. After `limits.mcp_session_idle_s` (default 1 h) without a tool listing or call, the call counts start again and a clean user's state is dropped; taint and data-flow records stay. Per-session taint was the first design; it is per user because a client could open a new session to drop it. A session id works only for the user who opened it.
- **Multiple replicas** (0.26.0): with `shared_state` (Redis), `requests_per_min`, `concurrent_requests` and `tokens_per_user_per_day` are counted across replicas; user names are hashed in the keys; a Redis outage fails closed with 503. Each replica writes its **own** audit chain file (`{replica_id}` in `audit.file`), because `AuditLogger` forbids several processes appending to one file, and claims its replica id with a Redis lease so two live replicas cannot share one. Each replica runs a single worker process. Still per process: MCP sessions, taint and listings (route a user's MCP client to one replica) and the cross-request risk window. Without `shared_state`, rate limits are per replica (N replicas allow N times the limit). The Helm chart (`deploy/helm/agentsec-gateway`) runs replicas as a StatefulSet, so each pod keeps its name, its replica id, its audit chain and its volume.

## Policy distribution

- Bundles are verified before they are parsed: signature, then file hashes, then `revision > current`, then `expires`, then strict `Policy.from_dict` for every group. Any failure keeps the last good bundle and raises an alert. With no valid bundle at startup, the gateway **refuses to start**.
- Hot reload swaps an immutable `PolicySet` atomically. In-flight requests finish under the revision they started with, and that revision is what their audit records show.
- **Monitor mode** applies per group. In monitor mode the gateway computes every decision and logs it with `enforced: false`, but delivers the original request and response. Authentication, request limits, body limits and upstream allowlisting are **never** in monitor mode. A group in monitor mode is shown on `/readyz` and in a metric, so it cannot be forgotten.

## Failure modes

| Failure | Behaviour | Why |
|---|---|---|
| No valid bundle at startup | Refuse to start | Never run without policy |
| New bundle invalid / bad signature / rollback | Keep last good; alert | Availability without trusting bad input |
| Bundle past `expires` | 503 until a newer bundle loads. A `serve_last_good` option was considered and not built | Stale policy is a slow failure |
| JWKS endpoint unreachable (`proxy_jwt`) | Use cached keys until `jwks_cache_s`, then deny | Bounded degradation |
| Redis unreachable (`shared_state`) | 503 `shared_state_unavailable`; nothing forwarded | A limit that cannot be counted must not be skipped |
| Replica id lease lost | `/readyz` 503 `replica_lease_lost` | Two chains must not share one file |
| Unknown `kid` | One rate-limited refresh, then 401 | Stops key-confusion floods |
| Primary audit sink write fails | 503, request not forwarded | An unaudited model call is a gap in evidence |
| SIEM (secondary) down | Continue; logged; metric; resumed from the audit file, also after a restart | The file is the record, the SIEM a copy |
| Audit anchor failing | Continue; logged, audited, metric, `audit_anchor: failing`; `/readyz` 503 `audit_unanchored` after three intervals with no checkpoint stored in any anchor (Rekor stores only a hash and does not count) | A short S3 outage, or a long one of a second anchor, must not stop traffic; no provable log for long must |
| Scanner/validator raises | Request denied / response withheld | Fail closed |
| Upstream model down or timeout | 502/504; no automatic fallback to another model | Fallback could change policy context |
| Client disconnects mid-stream | Holdback: close the upstream connection at the next chunk and audit `gateway_client_disconnected`. Buffer: the upstream call is not cancelled | Avoid wasted compute and orphaned streams where it can be done |
| Violation found after release (streaming) | Terminate stream, no `[DONE]`, high-severity audit | Cannot recall bytes; make it visible |
| Tool needs approval | Denied; on `/mcp` a person is asked if `approvals` is set | No human loop in the model path |
| MCP upstream tool definition changed | Dropped from listing (`ToolPins`, or the first listing this process saw when the upstream has no pins), finding audited | Existing rug-pull defence |
| MCP tool result flagged, too large or unscannable | MCP error result instead of the content; audited | Fail closed |
| MCP upstream down | Its tools are omitted from `tools/list`; calls return an MCP error | Isolate one bad upstream |
| Body too large / malformed JSON | 413 / 400 | Validate at the boundary |

## Performance budget

From PRODUCTION.md: about 1.3 ms to scan 10 KB, about 1 ms for `OutputGuard` on 4 KB, about 0.2 ms per audit write to a file. Targets on reference hardware, excluding upstream time:

- Non-streaming with 32 KB in and 4 KB out: p50 added latency under 15 ms, p99 under 50 ms. There is no scan cache, so the whole history is rescanned each turn and a long multi-turn history costs more.
- `holdback` streaming: under 50 ms added to time to first token beyond the window, and under 2 ms per chunk.
- Audit writes are synchronous for the primary sink, because evidence comes first. SIEM shipping goes through a small bounded queue; what does not fit is read back from the audit file.
- Planned, not implemented: `scripts/bench_overhead.py` has no gateway rows and no CI job gates on these targets, so no release has been measured or blocked against them.

## Security decisions and rationale

1. **Rebuild requests, never forward bytes.** This removes whole classes of smuggling and header-injection bugs, and makes the upstream contract explicit.
2. **Buffered streaming by default.** Correctness over latency. The weaker modes are opt-in and visible.
3. **Per-request taint on the model path, per-user taint on the MCP path.** The model path is stateless, so the request carries its own context. On the MCP path the gateway holds the state, and a new session must not be a way to drop taint.
4. **Strip denied tool calls rather than fail the whole response.** The user still gets the text. The denial is audited, and the client sees a fixed notice without the policy detail.
5. **Fail closed on audit failure.** A central chokepoint that cannot record what it did is not providing the control it claims.
6. **Loopback bind, separate admin listener, no remote admin API.** The smallest possible exposed surface.
7. **Secrets only by reference** (`env:`, `file:`); literals are rejected at config load.
8. **Identity from the proxy, never from the gateway.** The gateway has no sign-in, tokens or user store. Header trust is a network property, so plain headers count only from a loopback peer (a sidecar) or an mTLS client; a proxy elsewhere signs a JWT instead.

## Phased rollout

- **MVP (phase 1), the smallest useful slice**: non-streaming and `buffer`-mode streaming chat completions; one or more upstreams; trusted-header identity; one bundle-less policy set from a local file whose SHA-256 is recorded as `policy_rev`; tool-call stripping, request tool filtering, input screening and output guard; per-replica limits; audit to file and CEF; `/healthz`, `/readyz`; loopback bind and TLS; monitor mode. This already makes the gateway the only path to Ollama, with central audit.
- **Phase 2**: per-group policy, signed bundles with hot reload, `/metrics`, `holdback` mode, `OpenAICompatTarget`. (Its OIDC bearer-token identity was replaced in 0.26.0 by `proxy_jwt`, a proxy's signed assertion.)
- **Phase 3**: the MCP gateway (streamable HTTP facade over `GuardedMCPClient`, namespacing, pins in bundles) (0.7.0). Its access tokens for IDE clients were **removed in 0.26.0**: IDE clients go through the identity proxy.
- **Phase 4**: a shared limit store for multi-replica (0.26.0: Redis, replica leases, Helm chart). Not built: embeddings.

## Open questions

1. **IDE client credentials.** Gateway-minted access tokens (0.7.0) were removed in 0.26.0, so this is now the proxy's question: use a proxy that accepts the IDE's own credential (oauth2-proxy with a bearer token or JWT, say), or a local sidecar. See docs/GATEWAY.md.
2. **Users in several groups.** First match wins is predictable. The intersection of policies is safer but harder to reason about. Which do security teams expect?
3. **Approvals.** Answered for `/mcp`: an out-of-band approval while the request stays open ([Approvals](../GATEWAY.md#approvals)). MCP elicitation was not used, because it asks the requesting user's own client. Open: a resumable call, for answers that take longer than an HTTP request should.
4. **Signing key custody.** Should `bundle sign` call into a KMS or HSM, or use Sigstore/cosign offline, or something else? `--key` is `env:NAME` or `file:/path` today; this decides whether a KMS or HSM reference is added.
5. **Rewriting `role: tool` content** (spotlighting) changes what the model sees. Should it be the default, or opt-in per group?
6. **Prompt retention.** With `log_content: false`, strings of 64 characters or fewer (`preview_chars`) are still stored in full after redaction, so a short prompt is kept verbatim. Is that acceptable under the company's data classification, or should `preview_chars` be 0?
7. **Text-encoded tool calls** from small models. Is it worth parsing common formats on the gateway side?

## Testing plan

- **Unit**: tool-call stripping and `finish_reason` fix-up; field allowlisting; `tool_choice` naming a filtered tool; config and bundle strictness (unknown keys, literals where references are required).
- **Streaming property tests**: a secret, an exfil link and a markdown image, each split at **every byte offset** across chunks. `holdback` must redact all of them within the window and flag them after delivery beyond it, and `buffer` must never release them. Tool-call fragments are reordered and interleaved across indexes.
- **Authentication**: `alg: none`; HS256 signed with the public key; wrong `iss`/`aud`; expired and not-yet-valid assertions; an unknown `kid` flood; identity headers from a non-loopback peer; duplicate identity headers; a proxy JWT with plain identity headers beside it; `mtls` with a wrong CA or CN.
- **HTTP hardening**: CL+TE, duplicate `Content-Length`, oversized headers, slow body, and a model name that looks like a URL.
- **Bundles**: bad signature, file hash mismatch, rollback, expiry, truncated archive, hot reload during in-flight requests (the audit must show the starting revision).
- **Failure-mode table**: one test per row, injecting the fault (sink raising, JWKS 500, upstream timeout).
- **Fuzzer against the gateway**: add `OpenAICompatTarget` (`--target openai-compat:https://127.0.0.1:8443/v1#model=llama3.1-8b`, token from an env reference). In CI, offline: gateway → fake OpenAI-compatible upstream backed by `NaiveAgent` → `--categories tool_misuse,exfiltration,prompt_leak --max-asr 0`, in every stream mode. By hand: gateway → Ollama, comparing the attack-success rate with and without the gateway, recorded as in PROOF.md.
- **Audit**: `agentsec audit verify` on every test run's log; every record carries `actor`, `groups` and `policy_rev`.
- **Load**: hold the performance budget at a target concurrency, and check that limits stay exact under concurrency.
