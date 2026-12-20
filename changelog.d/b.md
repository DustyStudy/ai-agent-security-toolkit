## Added
- `sqlite:///path` and `redis://` / `rediss://` backends for `agentsec.state.open_store`. SQLite runs in WAL mode, is atomic across threads and processes on one host, survives a restart and is created owner-only (0600 on POSIX). Redis needs the `redis` extra and is shared by replicas on every host. Both pass the same conformance suite as `memory://`. Errors raise `agentsec.state.StateError` and never echo the URL or its password.
- PDP tenancy: `agentsec pdp serve --tenants tenants.yaml` gives each caller (named as in the tokens file) its own `policy`, `profile`, `max_concurrent` and `requests_per_minute`. The file has its own `version: 1` and a JSON Schema (`agentsec/schemas/tenants-v1.json`). An unknown key, a bad number, an unknown profile or a newer `version` stops the server at startup. A caller not listed gets the server's defaults. API: `agentsec.pdp.engine.Tenant`, `load_tenants()`, `Engine(..., tenants=)`. (The CLI flags are added in lane C's `commands/pdp.py`.)
- PDP per-caller quotas: `--caller-concurrent` (default 16 checks in flight) and `--requests-per-minute`. A caller over its quota gets 429 with `Retry-After` while other callers are still served. The quotas are counted in the state store, so replicas sharing it share them.
- `RiskWindow(..., store=)`: with a shared store every replica counts into one window, alerts fire once per window across replicas, and a restart keeps the window. The gateway uses it when `AGENTSEC_STATE_URL` is set.
- Gateway MCP taint is read from and written to the state store on every `/mcp` request when `AGENTSEC_STATE_URL` is set, so a user tainted on one replica is tainted on all of them and after a restart.
- `agentsec.integrations.claude_code.SessionBackend`: an optional `sessions=` argument to `handle()` that keeps session state somewhere other than `state_dir` files. The hook's default is unchanged.
- `StoreSessions.clear(caller, session=None)` in `agentsec.pdp.sessions`: an operator clears one caller's PDP session (taint and call counts) while the PDP runs. No request to the PDP can do this. See docs/STATE.md, "Clearing a session".

## Changed
- PDP session state (taint and call counts) lives in a state store instead of one JSONL file per session: `AGENTSEC_STATE_URL` if set, else `<state-dir>/pdp-state.db` (SQLite). A PDP restart keeps taint, and replicas that share a Redis (or, on one host, a SQLite file) share it.
- The PDP no longer takes the global `<state-dir>/.lock` file lock. A session is changed under a per-session lease in the store (30 s TTL, so a crashed replica cannot hold it). Audit appends are serialised per process.
- `agentsec pdp serve --max-concurrent` now defaults to 256 and is only a ceiling on open connections, taken before the caller is known. Fairness between callers comes from the per-caller quotas.
- The SQLite state store checkpoints its WAL in a background thread (every 0.5 s, PASSIVE) instead of inside whichever commit crossed 1,000 pages, which made one PDP check in a few hundred pay for the checkpoint and its fsyncs. A commit still checkpoints at 10,000 pages, so the WAL stays bounded.
- The gateway logs a startup warning when MCP upstreams or a risk window are configured and `AGENTSEC_STATE_URL` is unset (state per process).

## Breaking (upgrade note)
- **PDP sessions are keyed on the authenticated caller, not on the request's `session_id`.** All checks from one bearer token share one session: a new `session_id` no longer starts with no taint and fresh call limits. That was a bypass, and closing it is the point of the change. A session is narrower only when the caller's identity binds one: Envoy's `--envoy-identity-header` value, or a per-session credential (lane C). A body `session_id` that disagrees with a bound session is a 400. **Upgrade:** if you relied on `session_id` to separate runs, use per-session credentials (`agentsec pdp mint-session`), the recommended way to get taint per run, or give each run its own token. A bearer-token caller's taint is kept until an operator clears it. `session_id` is still required in tool-call and tool-result bodies and is still bound into scoped credentials.
- **PDP state from 0.26.0 is not carried over.** The per-session `<state-dir>/*.jsonl` files are no longer read, and the session keys changed with the keying fix. **Upgrade:** drain running agent sessions before you upgrade the PDP, then delete the old `*.jsonl` and `.lock` files in `--state-dir`.

## Security
- A client of the PDP's JSON API can no longer reset its taint or call limits by sending a fresh `session_id`.
- Taint survives a PDP or gateway restart and is seen by every replica that shares the state store. Before, each process kept its own, so a restart or a load balancer sending the next request elsewhere cleared it.
- Actor and caller names are hashed before they become state-store keys. They never appear in the store in clear.

## Notes for lane H (docs)
- New page `docs/STATE.md` (state store URLs, what each component keeps there, the deployment choices). Please link it from `docs/PDP.md`, `docs/GATEWAY.md` and the README, and document `--tenants`, `--caller-concurrent` and `--requests-per-minute` in `docs/PDP.md`.
