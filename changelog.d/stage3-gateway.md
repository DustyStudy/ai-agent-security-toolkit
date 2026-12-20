## Security
- `Gateway(config)` built in code now refuses `identity.mode: header` without `identity.header_secret`, as `agentsec serve` does. Before, only `serve` refused, and an embedded gateway let any loopback peer name any user.
- `proxy_jwt`: when the user claim is an address, an assertion without `email_verified` is refused. Before, a missing claim counted as verified. An explicit `email_verified: false`, or a non-boolean such as `1`, is refused too.
- A hot-reloaded policy bundle can no longer turn off blocking without consent: a group `mode: monitor` or a tool policy with `profile: monitor` needs `--allow-monitor` (or `AGENTSEC_ALLOW_MONITOR=1`) at start-up and on reload. Without it the reload is rejected (`gateway_bundle_rejected`); with it `profile_downgrade` is written. The start-up gate now also reads each group's tool-policy profile.
- The failed-authentication limiter no longer counts against a peer that proved it is the identity source (header mode: loopback with the header secret; mtls: an allowed client certificate), so a `kubectl port-forward` client cannot get the sidecar 429s. Unproven peers are still limited.
- MCP: a tainted user's state is no longer swept while its taint is not yet in the shared store (after a failed write), so the taint is not lost.

## Changed
- The failed-authentication limiter reads and counts in its worker pool, off the event loop: a slow Redis or a locked sqlite file no longer stalls every request.
- With a shared `state.url`, the risk window's history check reads only the newest 64 messages of a request (one store round trip and key each); older ones count as new. Run Redis with `maxmemory-policy noeviction` (docs/GATEWAY.md).
- `gateway_bundle_loaded` records each group's `modes` and `tool_profiles`.
- New `identity.proxy_jwt.email_verified_by_issuer` (default false).

## Breaking (upgrade note)
- Code that builds `Gateway(config)` in header mode without `identity.header_secret` now gets a `ConfigError`. **Upgrade:** set `identity.header_secret`, use `proxy_jwt` or `mtls`, or, for a gateway on a Unix socket or behind your own peer check, pass `Gateway(config, allow_unprotected_header_identity=True)`.
- `proxy_jwt` with `user_claim: email` (the default) now needs `email_verified: true` in the assertion. Google IAP sends `email` without `email_verified`, and Cloudflare Access and Pomerium assertions normally carry none either. **Upgrade:** for a proxy that only admits verified IdP accounts set `identity.proxy_jwt.email_verified_by_issuer: true`, or set `user_claim: sub`.
- A bundle that sets a group to `mode: monitor`, or ships a tool policy with `profile: monitor`, now needs `--allow-monitor` or `AGENTSEC_ALLOW_MONITOR=1`, at start-up and on reload. **Upgrade:** pass the flag if monitor is intended, or set those groups to `enforce`.
