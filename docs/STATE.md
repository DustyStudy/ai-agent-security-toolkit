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
use Redis across hosts. Redis needs the extra:

```
pip install "ai-agent-security-toolkit[redis]"
```

Put a Redis password in the URL (`rediss://:password@cache:6380/0`) through the environment
variable, from your secret manager. Never put it in a committed file. agentsec's error messages
never echo the URL.

## What uses it

| Component | What it keeps | Default without `AGENTSEC_STATE_URL` |
|---|---|---|
| PDP (`agentsec pdp serve`) | session taint and call counts, per-caller quotas | SQLite in `--state-dir` (`pdp-state.db`) |
| Gateway `/mcp` | each user's taint | per process |
| Gateway risk window (`risk:`) | flagged requests, seen messages, composition groups | per process |
| PDP credentials (lane C) | the `jti` replay cache | see docs/PDP.md |

Keys are `agentsec:<namespace>:<key>`. Caller, user and actor names are hashed before they
become keys, so names never appear in the store in clear. Taint never expires. Windows and
quotas expire with their window.

## Failure

A store that cannot answer fails closed. The PDP answers 503 (or 500 for a check already
running), and every agentsec client reads that as `block`. The gateway refuses the request.
Nothing is let through unchecked.

## PDP sessions

A PDP session is the authenticated caller. When the caller's identity binds a session, the
session is that one instead: Envoy's `--envoy-identity-header`, or a per-session credential.
The `session_id` a client sends never selects the session, so a fresh one cannot shed taint.
Give each agent run its own token or per-session credential if runs must not share taint.

Each session is changed under a short lease in the store, so two replicas cannot both admit
the last call a limit allows. A crashed replica's lease runs out after 30 seconds.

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

## Limits

- Audit appends are serialised per process. Give each PDP or gateway process its own audit
  file.
- The risk window counts in 16 time buckets, so its far edge moves in steps of
  `window_s / 16`.
- On the gateway, a taint recorded during a tool call reaches the store when that request
  ends. A request on another replica that starts during the call does not see it yet.
