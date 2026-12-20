## Added

- Gateway `state: {url: ...}` (default `$AGENTSEC_STATE_URL`, else `memory://`): the store behind the proxy-JWT replay cache and the failed-authentication limit. Point every replica at the same SQLite or Redis URL.
- Gateway `listen.auth_failures_per_min` (default 60, `0` turns it off): a client address that fails authentication this many times in a minute gets `429 auth_rate_limited` before identity is checked again. The count lives in `state.url`, so it holds across replicas.
- `identity.proxy_jwt.replay_cache: true`: each token's `jti` is accepted once (atomic `set_if_absent`, kept until `exp` + leeway). Tokens without a `jti` are refused while it is on. Turn it on for proxies that mint a token per request. Leave it off for Cloudflare Access and Pomerium, which send the same session assertion on every request.
- Audit `fsync`: `AGENTSEC_AUDIT_FSYNC=1`, or gateway `audit.fsync: true`, writes every record to disk before the call returns.
- Audit records for a block or deny (`action: block`, `verdict: deny`, or an enforced `*_blocked` event) are anchored at once, not at the next cadence.
- `WebhookApprover` (Slack/Teams) `identity`: `{header: X-Auth-Request-User, secret: env:NAME}` behind an SSO proxy (the proxy proves itself in `X-Agentsec-Proxy-Secret`), or `{proxy_jwt: {...}}` for a signed assertion. Each answer is audited as `approval_answered` with `approved_by` and `requester` (new `audit=` and `requester=` arguments).
- `profiles.require_allowed()`, and a `--allow-monitor` option on `agentsec serve` and `agentsec pdp serve`.
- `audit_chain_unkeyed`: the first audit record a gateway or PDP writes at start-up when `AGENTSEC_AUDIT_KEY=none`.
- `AGENTSEC_STATE_DIR` sets where the first-run audit chain key is kept.
- Docs pages for lane H to link: none new. Lane H: please update `docs/GATEWAY.md` (Identity, Frozen keys: `state.url`, `listen.auth_failures_per_min`, `identity.proxy_jwt.replay_cache`, `audit.fsync`) and `deploy/helm/agentsec-gateway` (`headerMode.allowAnyLoopbackPeer` can no longer start the gateway; the chart must set `identity.header_secret` in header mode).

## Changed

- Proxy JWT clock leeway defaults to 10 s (was 60) and is capped at 60 (was 300).

## Breaking (upgrade note)

- **Gateway identity:** `agentsec serve` (and `serve --check`) refuses to start in header identity mode without `identity.header_secret`. That includes a config with no `identity.mode`, because header was the default. Upgrade: use `identity.mode: proxy_jwt` or `mtls`, or set `identity.header_secret: env:NAME` and have the sidecar send it in `X-Agentsec-Proxy-Secret`. Generate one with `python -c "import secrets;print(secrets.token_urlsafe(32))"`. Every shipped entry point (the CLI, the Docker image, the Helm chart and the staging rehearsal) goes through `agentsec serve`. A `Gateway(config)` built directly in code does **not** enforce this default: it logs a warning and starts.
- **Audit chain keyed by default:** with `AGENTSEC_AUDIT_KEY` unset, a file audit log is HMAC-keyed with a key created on first run at `$AGENTSEC_STATE_DIR/audit-chain.key`. Otherwise it goes in `%LOCALAPPDATA%\agentsec\`, `$XDG_STATE_HOME/agentsec/` or `~/.local/state/agentsec/`. The key is hex, the same format as `file:` keys, mode 0600; on Windows it gets an owner-only ACL through `icacls`, with a warning if that fails. Back it up: `agentsec audit verify --key file:<path>` needs it. An existing unkeyed log keeps appending unkeyed, with a warning, so an upgrade never fails; move it aside to start a keyed one. A 0.26.0 unkeyed log still verifies when a default key exists, with an "unkeyed" warning. If the key directory cannot be written (a read-only home in a container), start-up fails with a message naming `AGENTSEC_AUDIT_KEY` and `AGENTSEC_STATE_DIR`. The image sets `AGENTSEC_STATE_DIR=/var/lib/agentsec/keys`, so the key sits on the data volume and survives restarts. The Helm charts inherit this setting. In a container, whoever can write the log can also read that key; to keep them apart, mount a key from a secret and set `AGENTSEC_AUDIT_KEY=file:` or `kms:`. **Opt-out:** `AGENTSEC_AUDIT_KEY=none` keeps the 0.26 unkeyed chain. It is a downgrade: it logs a loud warning, and a gateway or PDP writes `audit_chain_unkeyed` as its first record at start-up. The audit `key_id` is unchanged from 0.26.
- **Unanchored audit logs warn loudly** at start-up (once per file and process). Set `AGENTSEC_AUDIT_ANCHOR_DIR`, `_S3` or `_REKOR`, or set `AGENTSEC_AUDIT_ANCHOR=none` to accept an unanchored log.
- **Monitor needs consent:** `agentsec serve` and `agentsec pdp serve` refuse the `monitor` profile (`AGENTSEC_PROFILE=monitor`, `profile: monitor`, `--profile monitor`) and a gateway `mode: monitor`. Upgrade: add `--allow-monitor` to the command line, or set `AGENTSEC_ALLOW_MONITOR=1` in containers. Each allowed start writes a `profile_downgrade` audit record.
- **Approvers:** `WebhookApprover` refuses a plain-http `public_url` unless the host is loopback, and refuses any non-loopback `public_url` without `identity`. With an identity configured, the page shows nothing and records nothing (403) until the approver is proven. A requester answering "approve" to their own request is recorded as a deny (`reason: self-approval`).
- **Proxy JWT leeway:** a `leeway_s` above 60 is a config error. Tokens more than 10 s past `exp` are refused unless `leeway_s` is raised.

## Security

- Proxy-JWT replay protection is **opt-in** (`identity.proxy_jwt.replay_cache`, default false), not a default. Cloudflare Access and Pomerium forward the same session assertion on every request, so a one-use `jti` cache would refuse every request after the first. Google IAP has not been verified either way. When it is on with `state.url: memory://`, the gateway warns at start-up that the cache is per process and a second replica would accept a replay.
- The changes above close these gaps: forged identity headers from loopback peers (port-forward, sibling containers), audit chains anyone with write access could rebuild, silent monitor-mode rollouts, anonymous approvals, self-approval, approval pages over plain http, replayed proxy tokens (where the proxy mints one per request), and password-spraying floods of bad assertions.

## Known limits

- `requester` is set per `WebhookApprover`. Per-request requester binding needs the guard to pass the session's user (lane F follow-up).
- The monitor gate covers `serve` and `pdp serve`. The Claude Code hook and the LiteLLM guardrail (one process per call, or a library inside LiteLLM) are not gated. A policy bundle that switches to monitor after start-up is not re-checked.
- The failed-authentication limit uses the TCP peer address. Behind an L7 load balancer every client shares its address; raise the limit there or set it to 0.
