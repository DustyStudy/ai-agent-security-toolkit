# Policy decision point (PDP)

`agentsec pdp serve` runs agentsec's checks as a separate service. Agents, gateways, Envoy and the
Claude Code hook ask it over HTTP; the policy, the per-session state (taint, call counts) and the
audit log stay on the PDP host, out of reach of the agent and of the developer's machine.

| Endpoint | Checks | Same as in-process |
|---|---|---|
| `POST /v1/check/input` | live credentials, prompt injection; `untrusted: true` taints the session | `AgentMiddleware.screen_input` |
| `POST /v1/check/tool-call` | the tool policy: allowlist, arguments, DLP, limits, taint, data flow, DNS | `ToolGuard` / `agentsec hook` |
| `POST /v1/check/tool-result` | injection in a tool result; a hit taints the session and withholds the result. A result of a `returns_untrusted` tool, or of one the policy does not know, taints it too | the hook's `PostToolUse` scan |
| `POST /v1/check/output` | `OutputGuard.default()` under the caller's profile: secrets, PII, exfil links, active markup | `AgentMiddleware.screen_output` |
| `/envoy/ext_authz/...` | MCP `tools/call` in a request Envoy forwards | — |

Spec: [`src/agentsec/pdp/openapi.yaml`](../src/agentsec/pdp/openapi.yaml), also served at
`GET /v1/openapi.yaml`. Every answer is

```json
{"action": "allow|log|ask|block", "reason_code": "tool.undeclared", "remediation": "...",
 "risk": 1.0, "reasons": ["tool not in policy (default deny)"]}
```

plus `credential` (allowed tool call, signing key set), `redacted` (output) and `would_block`
(monitor profile). A client with no approver treats `ask` as `block`.

## Run it

```bash
# One '<caller> <token>' line per caller; tokens at least 32 characters.
python -c "import secrets; print('ci-agent', secrets.token_urlsafe(32))" > pdp.tokens
agentsec pdp keygen --out pdp-signing.pem          # optional: scoped credentials
agentsec pdp serve --policy policy.yaml --state-dir /var/lib/agentsec-pdp \
  --tokens-file pdp.tokens --signing-key pdp-signing.pem \
  --host 0.0.0.0 --tls-cert server.pem --tls-key server-key.pem [--client-ca ca.pem]
```

* **Auth**: `Authorization: Bearer <token>`; the caller name from the tokens file namespaces
  sessions (caller A cannot taint or reset caller B's session) and is the audit actor. Add
  `--client-ca` for mTLS on top (it needs `--tls-cert`). A bearer token is one session for all of its caller's runs:
  once tainted, it stays tainted across restarts until an operator clears it
  ([STATE.md](STATE.md#clearing-a-session)). **For taint per agent run, use per-session
  credentials** (`--session-key`, `agentsec pdp mint-session`; see [KEYS.md](KEYS.md)).
* **Transport**: plain HTTP only on loopback; anything else needs `--tls-cert/--tls-key`
  (TLS 1.3) or an explicit `--allow-plain-http` behind a TLS-terminating proxy or mesh.
* **Limits**: body over `--max-body` (1 MiB) → 413; no `Content-Length` → 411; a client that
  has not sent its whole request (TLS handshake, headers, body) within `--io-timeout` (10 s) is
  dropped, however slowly it trickles. `--max-concurrent` (default 256) is a
  pre-authentication ceiling on open connections: with that many open, stalled ones included, a
  new one is closed at once, before any token is read. It bounds sockets, not work; the per-caller
  quotas below bound work. One request per connection. A tool name over 1024 characters is a 400,
  and output over 200,000 characters is blocked unread.
* **Per-caller quotas**: `--caller-concurrent` (checks in flight per caller, default 16) and
  `--requests-per-minute` (no limit unless set), and the per-tenant values set with `--tenants`
  (below), apply after authentication, per caller. Over a quota the PDP answers `429` with
  a `Retry-After` header; every agentsec client reads that as `block`. See [STATE.md](STATE.md).
  On the Envoy path they count per identity ([below](#envoy-ext_authz)).
* **Large checks**: checks run in one process, and one of 200,000 characters can take a second of
  CPU or more. A check with a body over 2 KiB (32 KiB for a scan that asks a classifier) therefore
  waits its turn: one at a time per caller, two in all, `429` after 30 s. While it waits for a
  DNS answer or a busy session it lets another check run, then waits for a new turn. One caller
  with many slow checks in flight then does not run the others into their 5 s client timeout.
  Callers get about equal shares of the turns, however many checks each has in flight. A caller
  that sends bodies in a tight loop, or several callers flooding at once, can still slow the
  others that far: set `--requests-per-minute` if callers are not trusted to pace themselves.
* **Clearing a session**: taint outlives restarts, and only an operator can lift it:
  `agentsec pdp clear-session --state-dir DIR --caller NAME [--session ID] [--audit FILE]`
  (see [STATE.md](STATE.md#clearing-a-session)). Give `--audit` a file of its own, never the
  PDP's, and set another `AGENTSEC_REPLICA_ID` (or anchor folder or prefix) for the command: with
  its anchors among the PDP's, the PDP's intact log fails `audit verify --checkpoint`.
* **Profiles**: a `profile:` in the policy file wins, then `--profile strict|balanced|monitor`,
  then `$AGENTSEC_PROFILE`, else `balanced` (`agentsec.profiles`); the answers, the tool
  checks, the output check and the classifier use the same one, or the tenant's own.
  Answers are `agentsec.types.Outcome` fields (empty `reason_code` on allow) plus `reasons`.
  `strict` answers `block` where approval
  is needed (no approver behind the PDP); `balanced` answers `ask`; `--block-approvals` forces
  `block`. `monitor` answers `log` with `would_block: true` where `strict` would `ask` or
  `block`, and for output it would have redacted; it sends no `redacted` text, so deliver the
  text as it is.
* **Audit**: `--audit audit.jsonl` appends each decision (`pdp_decision`, plus the tool guard's
  own records) to a hash-chained log. One process may write a log, or its chain forks: the PDP
  holds a lock on `<file>.lock` while it runs (the folder must be writable), and a second
  `pdp serve`, `pdp clear-session --audit` or `audit-rotate` on that file exits 2. With
  Kubernetes, use a StatefulSet or `strategy: Recreate`: a rolling update would start the
  second PDP first. The lock file is private to the log's owner (or to the account that made
  it, if that was neither the owner nor root): run these commands as that account or as root.
* **Empty values**: an option given an empty value (`--client-ca "$CA"` with `CA` unset) exits 2;
  it does not count as left out. So does `--client-ca` without `--tls-cert`: plain HTTP asks for
  no client certificate.

### Fail closed

Every client in this repo answers `block` (`reason_code: pdp.unavailable`) when the PDP cannot be
reached, times out, redirects, answers anything but 200 (another 2xx included), oversized,
malformed (a repeated JSON key included) or not UTF-8, or with an unknown action. The PDP's own
faults, such as a damaged audit log, are a 500 `block` with no detail (`pdp.error`); the cause is
in its log.

| Language | Client | Credential verifier |
|---|---|---|
| Python | `agentsec.pdp.PdpClient` | `agentsec.pdp.verify_credential` |
| TypeScript (Node ≥ 22.18) | [`sdks/ts`](../sdks/ts) `PdpClient` | `verifyCredential` |
| Go | [`sdks/go`](../sdks/go) `pdp.NewClient` | `pdp.VerifyCredential` |
| Java 21 | [`sdks/java`](../sdks/java) `PdpClient` | `Credentials.verify` |

The TypeScript SDK is on npm as `@dustystudy/agentsec-pdp`. The Java SDK is on Maven Central as
`io.github.dustystudy:agentsec-pdp` (1.0.1).

The SDKs have no runtime dependencies. `https` is required except to a loopback host; loopback
requests never go through a proxy, whatever `HTTP_PROXY` or Node's proxy settings say. A token
that is not a valid HTTP header value is refused when the client is built.

## Scoped credentials for tool servers

With `--signing-key`, an allowed tool call's answer carries `credential`: an EdDSA (Ed25519) JWT

```json
{"iss": "agentsec-pdp", "aud": "agentsec-tools", "sub": "<caller>", "sid": "<session>",
 "tool": "send_email", "args_sha256": "<hex>", "iat": 1800000000, "exp": 1800000120, "jti": "..."}
```

valid for `--credential-ttl` seconds (default 120, at most 300). The agent passes it to the tool
server with the call; the tool server checks it with the PDP's **public** key (`.pub` from
`keygen`), so it cannot mint credentials itself:

```python
from agentsec.pdp import verify_credential
claims = verify_credential(token, public_pem, "send_email", raw_request_arguments)
```

Each credential works once: every verifier keeps the ids it has accepted in a process-wide
replay cache by default (Python `single_use=False`, TypeScript `replay: false`, Go
`AllowReplay: true`, Java `ReplayCache.DISABLED` turn that off, for a fleet that checks the
returned `jti` in a store of its own; several processes or hosts behind one `--audience` need
that, or a credential can be spent once per process). Pass the arguments as the raw request
bytes where you have them (Python `bytes`, TypeScript `Uint8Array`, Go `[]byte` or
`json.RawMessage`, Java `byte[]`): every SDK then refuses invalid UTF-8, which a loose decoder
would read as U+FFFD, so one credential cannot verify two different byte strings.

A call the PDP did not allow, with any argument changed, for another tool, expired, or replayed
is refused. `args_sha256` is the SHA-256 of the arguments in canonical JSON: keys in UTF-16
code-unit order (RFC 8785), no whitespace, only the escapes JSON requires, every number as a
double written the way ECMAScript writes it. A number of ±2^53 or more cannot be bound (2^53 + 1
reads as the double 2^53, so a credential for one would verify the other): the call is
still decided, but carries no credential, and every verifier refuses such arguments. Given raw
bytes, every verifier also refuses a number that is not exactly the double it reads as
(`9007199254740993.0`, `1.0000000000000001`), which a big-integer or decimal parser in the tool
would read as another number; `5.0`, `1E2` and `0.10` are fine. The four
implementations are tested against the same vectors,
[`sdks/testdata/vectors.json`](../sdks/testdata/vectors.json).

## Envoy `ext_authz`

Put the PDP in front of an MCP server (or any JSON-RPC tool endpoint) with Envoy's HTTP
`ext_authz` filter. Envoy forwards the client's method, path and body; the PDP checks every
`tools/call` in it (batches too) and answers 200 or 403. `ask` is 403: Envoy has nobody to ask.

```yaml
http_filters:
- name: envoy.filters.http.ext_authz
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
    failure_mode_allow: false            # PDP down = denied; keep it false
    with_request_body:
      max_request_bytes: 1048576
      allow_partial_message: false       # the PDP also refuses x-envoy-auth-partial-body: true
    allowed_headers:
      patterns:
      - {exact: x-agentsec-identity}     # set from the client's JWT claim or mTLS SAN
      - {exact: content-type}            # required: a body without it is 403
      - {exact: content-encoding}        # so that the PDP can refuse it
    http_service:
      server_uri: {uri: "https://pdp.internal:8787", cluster: agentsec_pdp, timeout: 5s}
      path_prefix: /envoy/ext_authz
      authorization_request:
        headers_to_add:                  # overrides any client copy of the header
        - {key: x-agentsec-pdp-token, value: "%ENVIRONMENT(AGENTSEC_PDP_TOKEN)%"}
      authorization_response:
        allowed_upstream_headers:
          patterns: [{exact: x-agentsec-credential}, {exact: x-agentsec-decision}]
```

The Envoy route authenticates by `x-agentsec-pdp-token`, not `Authorization` (that header is the
client's own). A body-less `GET`/`HEAD`/`DELETE`/`OPTIONS` is allowed (nothing to check; a chunked body still
counts as a body); two copies of the token or identity header are refused, and so is an
identity value with a comma (Envoy joins a client's copy and its own into `a,b`); any
other request without a body, with a partial body or with a body that is not JSON-RPC is 403.

The upstream decodes the body as the client's `Content-Type` and `Content-Encoding` say, so
Envoy must forward both to the PDP (`allowed_headers`; Istio: `includeRequestHeadersInCheck`).
A body needs exactly one JSON type (`application/json`, `application/*+json`,
`application/json-rpc`, `application/jsonrequest`), with no parameter but `charset=utf-8`,
and must be UTF-8 with no byte order mark. Anything else is 403, and so is a missing header:
`charset=utf-7` can turn what reads as a `tools/list` into a `tools/call`. A
`Content-Encoding` other than `identity` is 403 too. The PDP cannot tell one that Envoy did
not forward from none, so also remove `content-encoding` in the header-mutation filter below.

Every client behind one Envoy shares its token, so `--envoy-identity-header` names a header
Envoy sets from the authenticated client (a `jwt_authn` claim via `claim_to_headers`, or the
mTLS SAN), and a `tools/call` is 403 without it (`pdp.no_identity`, also when the PDP was
started without the flag). Taint and call limits are kept per identity, not per
`mcp-session-id`: the client picks that id, and a fresh one would start clean. So pick the
claim for how long state should last: a per-run claim (a session or run id your identity
provider issues) gives each agent run its own state; a per-user claim keeps a user tainted
until the PDP's state directory is cleared. The header is only as good as Envoy's handling of it: require the
JWT (or client certificate) on the route, so no request reaches `ext_authz` without one, and
remove any copy the client sent with a header-mutation filter placed before `jwt_authn` and
`ext_authz` (a route's `request_headers_to_remove` runs too late).

Quotas and turns for large checks count per identity as well: `--caller-concurrent`,
`--requests-per-minute`, and a `--tenants` entry for Envoy's caller, are what each identity
gets. A request counts as one check before its body is read as JSON, so one that is then
refused counts too. A batch counts as many as it holds `tools/call`; one with more than the
limit is 403. Nothing limits one Envoy's total but `--max-concurrent` and the two
turns for large checks, and with a per-run claim a client that can get new runs gets new quotas:
limit that where the claim is issued, or in Envoy.

A fault of the PDP's own, a state store that is down included, and an HTTP method it does not
know (`TRACE`, `PROPFIND`) are 403 here, because Envoy with
`failure_mode_allow: true` forwards the request on a 5xx. Keep it `false` all the same: a PDP
that is down, or drops the connection at `--max-concurrent` or `--io-timeout`, sends no answer.

With a signing key, an allowed request holding one `tools/call` gets `x-agentsec-credential`,
which Envoy passes upstream so the tool server can verify it.

## Claude Code: policy the developer cannot edit

`agentsec hook` reads the policy from the developer's disk, so the developer (or an agent with
shell access) can change it. `agentsec hook-remote` asks a PDP instead:

```json
{"hooks": {
  "PreToolUse":  [{"hooks": [{"type": "command", "command": "agentsec hook-remote --pdp-url https://pdp.internal:8787 --token-file /etc/agentsec/pdp.token", "onFailure": "block"}]}],
  "PostToolUse": [{"hooks": [{"type": "command", "command": "agentsec hook-remote --pdp-url https://pdp.internal:8787 --token-file /etc/agentsec/pdp.token"}]}],
  "UserPromptSubmit": [{"hooks": [{"type": "command", "command": "agentsec hook-remote --pdp-url https://pdp.internal:8787 --token-file /etc/agentsec/pdp.token"}]}]
}}
```

Put this in Claude Code's **managed settings** (deployed by your MDM, with
`allowManagedHooksOnly`) so the user cannot remove the hook, and make the token file readable
only by a group the user is not root over. The PDP runs taint, limits, DLP, DNS and the injection
scan; the hook still runs locally the checks that need the checkout (live credentials in a
`git commit`, in a prompt). Any failure, PDP unreachable included, exits 2 and blocks the call.
So does hook input over 8 MiB, which is never read past the cap (the PDP's `--max-body`, 1 MiB
by default, refuses a smaller event with 413, which also blocks).
If the PDP misses a tool result and then the call that would taint the session, the hook keeps
a marker (mode 0600) under `--state-dir` (default `~/.agentsec/hook-remote`) and replays the
taint before the next tool call, which is blocked until the PDP takes it. Keep that directory
out of the agent's writable paths, as for the local hook's state.
`--allow-own-remote-push` is local-only and not available remotely. Serve this PDP with
`--profile balanced` if Claude Code should show its permission prompt for calls that need
approval; `strict` blocks them.

## State and tenants

* **State store.** Session taint, call counts and quotas live in a SQLite database,
  `pdp-state.db`, in `--state-dir` by default, so they survive a restart. Set
  `AGENTSEC_STATE_URL` (`sqlite:///path`, `redis://host:port/db`) to share them across replicas.
  A store that cannot answer fails closed (503, read as `block`; 403 to Envoy). Details: [STATE.md](STATE.md).
* **Tenants.** `agentsec pdp serve --tenants tenants.yaml` gives named callers their own
  policy, profile and quotas. The file is `version: 1` and is checked against
  `agentsec/schemas/tenants-v1.json`; a caller not listed gets the server's own settings, and a
  bad file stops the server at startup. Format and an example: [STATE.md](STATE.md#pdp-tenants).

## Limits

* `flow.value_labels` (on by default) stops data copied from an untrusted result, as in process,
  if the client sends results to `/v1/check/tool-result`; text sent to `/v1/check/input` only
  taints. A result of a `returns_untrusted` or unknown tool also taints the session, so after it
  every `side_effects` call is refused or needs approval, not only one that copies data (stricter
  than in process). Labels are kept for the tools session taint does not stop as firmly: a `public_sink`
  tool that is not `side_effects`, any sink with `taint` off, and every sink with
  `flow.action: deny` where taint only asks. They last as long as the session and stop at
  200,000 fingerprints (from about 1 MB of text); after that every call to such a tool needs
  approval, or is blocked under `strict`, until the session is cleared. Use per-session
  credentials for agents that read a lot. A session's labels take up to about 3 MB in the store
  (none once past the limit) and, as taint does, stay until `clear-session`. A call to a labeled
  tool from a session that read much takes a turn among the large checks.
* Without a shared state store, run one PDP process per `--state-dir`: with the default SQLite
  file, several replicas need sticky routing by caller. Point `AGENTSEC_STATE_URL` at Redis to
  run more than one.
* Credentials bind the tool and its arguments, not the tool server's own identity beyond
  `aud`; give each tool server its own `--audience` PDP (or deployment) if they must not accept
  each other's credentials. A call allowed after a human `ask` gets no credential.
* Ed25519 is not post-quantum. It is what every SDK's standard library verifies today.
