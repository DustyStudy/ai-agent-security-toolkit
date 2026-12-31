# Shared state

Taint, call limits, risk windows and quotas must survive a restart and be seen by every
replica. Otherwise a restart, or a load balancer sending the next request elsewhere, starts the
agent clean. agentsec keeps that state in a **state store**, chosen by one URL:

| URL | Where the state lives | Use it for |
|---|---|---|
| `memory://` | this process only | development, tests, one process |
| `sqlite:///path/state.db` | one SQLite file (WAL mode) | one host, any number of processes |
| `redis://host:6379/0`, `rediss://...` | a Redis server | replicas on several hosts |

Set it with `AGENTSEC_STATE_URL`. For SQLite, three slashes give a relative path
(`sqlite:///state.db`), four an absolute one (`sqlite:////var/lib/agentsec/state.db`), and on
Windows use `sqlite:///C:/agentsec/state.db`. Don't put a SQLite file on a network filesystem:
use Redis across hosts.

The gateway also reads `state: {url: ...}` from gateway.yaml, and that value wins over
`AGENTSEC_STATE_URL`. Either one is checked at startup: a URL with another scheme, an
upper-case scheme or a malformed SQLite path stops the gateway. So does plain `redis://` to a
host other than loopback, or `rediss://` with `ssl_cert_reqs`/`ssl_check_hostname` in it,
unless you set `state: {allow_plaintext_redis: true}`.

The PDP applies the same Redis checks (`agentsec.state.redis_url`) to every Redis URL it opens:
`AGENTSEC_STATE_URL` for `agentsec pdp serve`, and `--state-url` or `AGENTSEC_STATE_URL` for
`agentsec pdp clear-session`. A URL that fails them exits with code 2 before any connection is
made. The opt-in is `--allow-plaintext-redis` on either command.

gateway.yaml never holds a password. A `state.url` with one (`rediss://:password@cache:6380/0`)
stops the gateway at startup. Write a reference instead, `state: {url: 'env:STATE_REDIS_URL'}`
or `state: {url: 'file:/run/secrets/state-url'}`, resolved as for `shared_state.redis`, and
checked like a written URL once resolved. `AGENTSEC_STATE_URL` itself may hold the password.
Redis needs the extra:

```
pip install "ai-agent-security-toolkit[redis]"
```

Put a Redis password in the URL (`rediss://:password@cache:6380/0`) through the environment
variable, from your secret manager. Never put it in a committed file. agentsec's error messages
never echo the URL.

## What uses it

| Component | What it keeps | Default without `AGENTSEC_STATE_URL` |
|---|---|---|
| PDP (`agentsec pdp serve`) | session taint, call counts and data-flow fingerprints, per-caller quotas | SQLite in `--state-dir` (`pdp-state.db`) |
| Gateway `/mcp` | each user's taint and data-flow fingerprints (call counts stay per process) | per process |
| Gateway risk window (`risk:`) | flagged requests, seen messages, composition groups | per process |
| PDP credentials | the `jti` replay cache | see docs/PDP.md |

Keys are `agentsec:<namespace>:<key>`. Caller, user and actor names are hashed before they
become keys, so names never appear in the store in clear. Taint and data-flow fingerprints never expire. Windows and
quotas expire with their window.

## Failure

A store that cannot answer fails closed. The PDP answers 503 (or 500 for a check already
running), and every agentsec client reads that as `block`. On the Envoy path both are 403,
since Envoy with `failure_mode_allow: true` lets a request through on a 5xx. The gateway refuses the request.
Nothing is let through unchecked.

## PDP sessions

A PDP session is the authenticated caller. When the caller's identity binds a session, the
session is that one instead: Envoy's `--envoy-identity-header`, or a per-session credential.
The `session_id` a client sends never selects the session, so a fresh one cannot shed taint.

With a plain bearer token, every run of that caller shares one session. Its taint is never
lifted, and it is kept in the store across restarts until an operator clears it. **For taint
per agent run, use per-session credentials**: start the PDP with `--session-key`, and have the
orchestrator run `agentsec pdp mint-session --caller <caller> --session <run id>` for each run
(see [KEYS.md](KEYS.md)). Each run then starts clean, and its taint ends with it.

The record keeps the names of at most 64 taint sources, each cut to 200 characters. Past that the
session stays tainted; only the names are dropped.

### Clearing a session

Only an operator can clear a session; no request to the PDP can. Clearing drops everything kept
(taint, call counts, data-flow fingerprints) of one caller, or one caller's bound session. Other callers are
untouched. This is safe while the PDP is running, from any host that can reach the store:

```bash
agentsec pdp clear-session --state-dir /var/lib/agentsec-pdp --caller ci-agent
AGENTSEC_REPLICA_ID=operator \
agentsec pdp clear-session --state-url "$AGENTSEC_STATE_URL" --caller ci-agent --session run-42 \
  --audit /var/log/agentsec/operator-audit.jsonl   # not the PDP's own audit file
```

If the command runs with the PDP's `AGENTSEC_AUDIT_ANCHOR_*` settings (as with `kubectl exec`), give it an
`AGENTSEC_REPLICA_ID` of its own, as above, or another anchor folder or prefix: with its anchors among
the PDP's, the PDP's intact log fails `audit verify --checkpoint` as TAMPERED, and a locked anchor cannot
be deleted. Use one id per audit file.

Give the PDP's `--state-dir` or a `--state-url` (`sqlite:///...`, `redis://...`); `$AGENTSEC_STATE_URL`
wins over `--state-dir`, as it does for `pdp serve`. `--session` clears one bound session and
leaves the caller's other sessions alone. The command exits 0 if a session was cleared and 1 if
none matched. With `--audit` it appends two records (actor `operator`) to a hash-chained audit log, so
a reset is on the record: `pdp_session_clear_started` before anything is cleared, and
`pdp_session_cleared` with the result. If the log cannot be opened, its key cannot be loaded or the
first record cannot be written (a full disk, a bad `AGENTSEC_AUDIT_*` setting), or `--audit` is empty (an
unset variable in a script), nothing is cleared. The same goes for a file another process is writing, such
as a running PDP's own `--audit` file: a second writer would fork its chain, and it would never verify again. If the second cannot be written, the command says so. If
the state store fails during the reset, the session may still be there: only the first record is written,
so run the command again. Each of these exits 2. From Python the same reset,
without the records, is:

```bash
python -c "
from agentsec.pdp.sessions import StoreSessions
from agentsec.state import open_store
store = open_store('sqlite:////var/lib/agentsec-pdp/pdp-state.db', 'pdp')  # or \$AGENTSEC_STATE_URL
print(StoreSessions(store).clear('ci-agent'))           # a bearer-token caller
# print(StoreSessions(store).clear('ci-agent', 'run-42'))  # one bound session
"
```

That prints `True` if there was a record. Clear a session only after you have checked what
tainted it: the taint is there because the session read untrusted content. To reset every
session at once, stop the PDP and delete `pdp-state.db`.

### Clearing a gateway user

A `/mcp` user's taint and data-flow records also stay until an operator clears them. Stop every
gateway that uses the store first: a running one still holds them in memory. Then run, with the
user name as the identity proxy sends it:

```bash
python -c "
from agentsec.gateway.mcp_flow import clear_user
from agentsec.state import open_store
store = open_store('sqlite:////var/lib/agentsec/state.db', 'gateway')  # or \$AGENTSEC_STATE_URL
print(clear_user(store, 'alice@corp.example'))
"
```

That prints `True` if there was a record. It writes no audit record, so note who cleared whom and why.

### Session leases

Each session is changed under a short lease in the store, so two replicas cannot both admit
the last call a limit allows. A crashed replica's lease runs out after 30 seconds. The lease
is fenced by its owner token:

- Every write of the session record is `set_fenced` on the lease key and token.
- Release is `compare_and_delete`.

A check that runs past its lease, after another replica has taken the lease, cannot write:
it fails closed (`SessionBusy`, a block). Its release cannot delete the new holder's lease.

0.26 kept PDP sessions as `<hash>.jsonl` files in `--state-dir`, and 1.0 does not read them.
At startup the PDP logs a warning naming how many such files it found. Drain 0.26 sessions
before you upgrade, then delete the files.

## Store interface

A backend implements `get`, `set`, `set_if_absent`, `incr`, `delete` and `close`, plus two
atomic methods the PDP's session lease needs (new in 1.0):

- `compare_and_delete(key, expected) -> bool` deletes `key` only if it holds `expected`.
- `set_fenced(key, value, fence_key, fence_value, ttl=None) -> bool` stores `value` only while
  `fence_key` holds `fence_value`.

Memory and SQLite do each of these in one lock or one statement, and Redis in one Lua script.
On Redis Cluster both keys would have to share a hash slot, and the bundled backend does not
support Cluster. A custom store passed as `Engine(store=...)` that lacks either method fails
closed: every PDP session write is refused.

## PDP tenants

`agentsec pdp serve --tenants tenants.yaml` gives callers their own settings. The schema is
`agentsec/schemas/tenants-v1.json`:

```yaml
version: 1
tenants:
  ci-agent:              # a caller name from the tokens file
    policy: ci-policy.yaml   # relative to this file
    profile: strict
    max_concurrent: 8
    requests_per_minute: 600
  support-bot:
    profile: monitor
```

Every setting is optional. **A caller not listed gets the server's policy, profile and quotas**
(`--policy`, `--profile`, `--caller-concurrent`, `--requests-per-minute`). An unknown key, a
bad number, an unknown profile or a `version` newer than this agentsec reads stops the server
at startup with a message naming the problem.

A tenant's tool policy gets its limits and argument checks from the tenant's `profile`, else from a
`profile:` in its policy file, else from the server's profile. A setting written in the policy file
still wins over a profile's default. If the tenant's `profile` and its policy file name different
profiles, the server does not start.

## Limits

- Audit appends are serialised per process. Give each PDP or gateway process its own audit
  file.
- The risk window counts in 16 time buckets, so its far edge moves in steps of
  `window_s / 16`.
- On the gateway, taint or a data-flow record from a tool call reaches the store when that request
  ends. A request on another replica that starts during the call does not see it yet.
- The SQLite store runs WAL with `synchronous=NORMAL`. A crashed or killed process loses
  nothing it wrote. A power cut or an OS crash can drop the writes of the last moments
  (taint, call counts, quota counters) but never corrupts the file. A session tainted just
  before a power cut can come back clean. Redis keeps what its own persistence settings keep
  (`appendfsync`).
- Each process using a SQLite store runs a background thread that checkpoints the WAL every
  0.5 s, so checks do not pay for checkpoints. Under writes that never pause, a commit
  checkpoints itself once the WAL reaches 10,000 pages (about 40 MB), which bounds the
  `-wal` file.
