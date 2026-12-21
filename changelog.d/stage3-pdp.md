## Security

- PDP Envoy endpoint (`/envoy/ext_authz/*`): only static tokens authenticate. A per-session credential is now 401 there. Before, it was accepted with the session taken from the client's identity header, so a credential bound to a tainted session could get a fresh one.
- PDP token file: emptying or deleting the file now revokes every static token. Before, the old tokens stayed. A file that does not parse keeps only the old tokens still written in it, and logs an error. Per-session credentials keep working. See docs/KEYS.md.
- PDP state URL: `agentsec pdp serve` and `agentsec pdp clear-session` refuse a plain `redis://` URL to a non-loopback host, or one with `ssl_cert_reqs`/`ssl_check_hostname` in its query, unless `--allow-plaintext-redis` is given. These are the gateway's checks, now in `agentsec.state.redis_url`.
- PDP session lease is fenced. Each session write is atomic on the lease's owner token, and release deletes only the releaser's own lease. A check that runs past its 30 s lease now fails closed. Before, it could overwrite a newer check's taint or call counts, or delete the new holder's lease.
- PDP per-caller in-flight quota: a release after the count expired no longer leaves the counter without a TTL. Before, leaked slots could lock a caller out for good.
- A per-session or scoped credential nested deeply enough to raise `RecursionError` is now refused cleanly.
- `agentsec pdp keygen` creates `<out>.pub` with mode 0644 whatever the umask (it was 0666 under umask 000, so anyone could swap the verify key). The command never overwrites the file or follows a link planted there. If the `.pub` already exists, no private key is left behind.
- `examples/deploy/envoy-istio`: Envoy and Istio strip client-sent `x-agentsec-credential` and `x-agentsec-decision` before ext_authz.

## Changed

- `StateStore` gains `compare_and_delete(key, expected)` and `set_fenced(key, value, fence_key, fence_value, ttl=None)`, both atomic. They are implemented for memory, SQLite and Redis (Lua). See docs/STATE.md.
- `agentsec.state.redis_url` holds the Redis URL checks. `agentsec.gateway.config.redis_url` still raises `ConfigError` as before.
- The PDP logs a warning at startup when `--state-dir` holds 0.26 session files (`<hash>.jsonl`), which 1.0 ignores.

## Breaking (upgrade note)

- A PDP whose `AGENTSEC_STATE_URL` is plain `redis://` to another host now refuses to start. **Upgrade:** use `rediss://`, or pass `--allow-plaintext-redis` on a network you trust.
- An empty or missing PDP token file no longer keeps the old tokens. **Upgrade:** to rotate, edit the file in place and never truncate it first, or write the new file and rename it over the old one.
- Envoy deployments that put a per-session credential in `x-agentsec-pdp-token` get 401. **Upgrade:** give Envoy a static token from `--tokens-file`.
- A custom `StateStore` passed to the PDP must implement `compare_and_delete` and `set_fenced`. Without them, every session write fails closed.
- `StoreSessions.record` and `taint` must run inside `locked(session_id)`. Outside it they raise `SessionBusy`.
