# Gateway staging rehearsal kit

Runs the five controls in [docs/PRODUCTION.md, "Gateway acceptance before employee rollout"](../../docs/PRODUCTION.md#gateway-acceptance-before-employee-rollout) against a gateway image, with stand-ins for everything around it. With the stand-ins it's a rehearsal: it does **not** replace the acceptance run against a deployment's real IdP, network and log pipeline. For that, point `accept.sh` at your own staging ([below](#your-own-staging)). Results are in `RELEASE_CHECKLIST.md`, R20a and R20b.

Stand-ins (all in `helpers/`, all throwaway): an identity proxy that maps a cookie `sso=<user>` to `X-Auth-Request-*` from `work/idp/users.json` (the "IdP"; it runs as a sidecar in the gateway's network namespace, so the gateway sees a loopback peer and honours the headers, `identity.mode: header`), two OpenAI-compatible model stubs and an MCP server (`tickets`) behind a throwaway internal CA, a model stub behind an untrusted CA, and an HTTPS SIEM collector. The bundle has two groups (`ml-platform`, `support`) with different models and tools, and a third (`crm`) for the failover check.

```bash
export GW_IMAGE=ghcr.io/dustystudy/ai-agent-security-toolkit@sha256:<digest>   # or a local build; check it with `gh attestation verify` first
./setup.sh                    # CA, keys, signed bundles rev 1 and 2, gateway.yaml -> ./work
./up.sh bundle-v1             # stand-ins, gateway (read-only, no capabilities), identity proxy as its sidecar
./accept.sh controls          # the minimum evidence, in one run
./accept.sh approvals         # approved, refused, self-approved and expired writes
./accept.sh coverage          # an allowed and a denied case for every write-capable tool (fresh stack)
./up.sh bundle-v1 replica-b && ./accept.sh failover   # kills replica A; ./up.sh bundle-v1 gw-only brings it back
./client.sh identity; ./client.sh network; ./client.sh tools; ./client.sh secrets
# remove erin from work/idp/users.json, then:
./client.sh after-idp-removal
# audit: docker cp stg-gateway:/var/lib/agentsec/audit.jsonl ., keep a checkpoint {seq, hash} of the
# last record off the host, compare request ids with work/log/siem.jsonl, `agentsec audit verify --checkpoint`
# rollback: GW_IMAGE=<older> ./up.sh bundle-v1 gw-only (recreates the proxy too); ./client.sh smoke; then bundle-v2 (accepted) and bundle-v1 (refused)
./down.sh
```

Each check prints one JSON line with `"pass"`. `MODE=local` (default) puts employees and backends on two internal Docker networks on one host. `MODE=aws` publishes the proxy's port 8080 (on the gateway container) and the stand-ins on 9441-9445 of the gateway host, on its private address only (`BIND_ADDR`, by default the source address of its default route; the gateway reaches the stand-ins there too), and expects the employee checks to run on another host: set `PROXY_URL`, `DIRECT_URL` and `UPSTREAM_URLS` there, and let security groups do the isolation. As a control, run the network checks on the gateway host itself against its private IP, not `127.0.0.1`: `client.sh` runs in a container, where `127.0.0.1` is the container, so a loopback control reaches nothing and cannot fail.

Runs on Linux, or in Git Bash with Docker Desktop. After `./up.sh bundle-v2`, run `BUNDLE=bundle-v2 ./accept.sh controls`. If Docker says a subnet overlaps, set `EDGE_NET` and `BACKEND_NET` (`/24` prefixes such as `10.213.28`).

## What `accept.sh` proves

It exits 1 unless every check passes, and writes `work/log/<check>-evidence.json` for the rollout record.

| Check | Evidence |
| --- | --- |
| `controls` | A permitted read, a denied write and a second read, each with a random marker in its arguments. The MCP server's own log must show both reads and not the write; the second read shows that the log was live after the denial. |
| | From the employee side, the gateway and the upstreams refuse a direct connection. From the gateway side the upstream addresses the employee side tried must answer, so a mistyped one fails. The gateway address has no such control: check `DIRECT_URL` yourself. |
| | The audit records of each call, read from the log pipeline: the decision, in enforce mode, with the approved policy revision, from a replica that runs the approved image digest. |
| `failover` | Replica B serves the user, replica A returns a sensitive value, A is stopped, and the value is sent to a `public_sink` tool on B. B must deny it with no downstream call, and still accept harmless text. The audit records must show two different replicas. Both need the same [`state.url`](../../docs/STATE.md); 1.3.0 and older fail this check. |
| `coverage` | Every write-capable tool in the signed bundle has an allowed and a denied case, per group. Details [below](#coverage-the-release-gate). |

`approvals` (`MODE=local` only: it plays the approver too) sends four writes after an untrusted read. The approved one must reach the MCP server exactly once; the refused, self-approved and unanswered ones never. Someone who is no approver must see nothing, a used link must be dead, and the audit log must tie each write to who answered it by call id.

Before 1.4.0, `/mcp` answers carried no `x-request-id`, so the client sends a `/v1/models` request before and after each call, and the decision must be the only one of that user between the two. Use a test account that nothing else uses.

## Coverage: the release gate

`controls` tries the one write you name. `coverage` fails as long as any write-capable tool is untested, so a tool added to the policy cannot ship without cases. Run it in the pipeline that releases the policy, the image or an MCP server, and release only on exit code 0 of the `evidence` half (or of a run without halves).

It lists the tools each test account gets from the running gateway, runs the cases of a file (`COVERAGE_CASES`; the stand-ins use [conf/coverage-cases.json](conf/coverage-cases.json)), and compares both with the signed bundle:

- **What counts as a write:** a tool with `side_effects` or `public_sink`, one whose name has a verb such as `delete`, one with `require_approval`, and any tool whose server does not set `readOnlyHint: true`. If a tool only reads but its server does not say so, review it and list it under `read_only` with the `reason` and the `sha256` of its definition from the evidence file; a changed definition needs a new review. A tool whose server says it writes fails until the policy says so too. The gate believes a server that wrongly says a tool only reads, so give every write `side_effects` in the policy.
- **What each write needs:** an `allow` and a `deny` case in every group that may call it. The allowed call must appear in the MCP server's log exactly once and the denied one never. The group comes from the audit record, not from the file. A denied case carries `{marker}` in the same argument as an allowed case of that tool, which shows that the server logs it; read the `reason` in the evidence to see that the refusal is the one you meant.
- **The right record:** an allowed write names a `readback`, a read whose result must hold `expect` after the write and not before. Use another account for it, since a read taints its user. Where nothing can read it back, give the reason as `no_readback`; the report lists it.
- **Waivers:** only for a tool the client runs itself, which no case here can reach: `"<group>/<tool>": "<reason>"` under `waived`. A tool served on `/mcp` cannot be waived.

`{marker}` in `args` and `readback` becomes a random text, so each case touches a record of its own. A case with an `approver` waits for that person: in `MODE=own` the run prints who must press what. The last case for each MCP server must be an allowed one. After its first MCP call a user is tainted, so give a write that needs a clean session its own account, one that was not used before or whose state was [cleared](../../docs/STATE.md).

`work/log/coverage-evidence.json` has, per group and tool, the SHA-256 of the tool definition, whether a pin in the bundle matches it, the cases, and above them the policy revision and image digest. Without pins a server can change a definition after the run: pin the tools, and run this again when a pin changes. Not covered: tools a server offers that no policy names (the gateway refuses them), and whether a case's arguments are the ones that matter for your business.

The MCP servers' log (`DOWNSTREAM_LOG`, all servers in one) needs exactly one record per call, on one line or as an item of one JSON array, with the tool's own name and its arguments.

## Your own staging

`MODE=own` starts nothing and needs only Docker and `GW_IMAGE` (the published image, as the place the checks run). Run `accept.sh controls calls` on the employee network, copy `work/log/controls-client.jsonl` to a host that reaches the upstreams and the logs, and run `accept.sh controls evidence` there. The same goes for `failover` and `coverage`. `calls` needs the settings above the line of `STOP_A`, `STOP_A` itself and the cases with their accounts, `evidence` the others below it; `WAIT_S` and `SSL_CERT_FILE` serve both.

| Setting | Value |
| --- | --- |
| `PROXY_URL`, `PROXY_B_URL` | The identity proxy; for `failover`, the address of each replica (the same one twice behind a load balancer) |
| `DIRECT_URL`, `UPSTREAM_URLS` | The gateway's own listener; `name=url,...` of the model and MCP upstreams, all `http(s)://` |
| `DIRECT_HEADERS` | JSON: a forged identity as your proxy would send it (your `identity.user_header` and `groups_header`), and a `Host` from `listen.allowed_hosts`. A refusal of the Host alone fails the check, since it proves nothing about identity |
| `USER_HEADER`, `FLOW_USER_HEADER` | The test account's session, such as `Cookie: _oauth2_proxy=...` |
| `READ_TOOL`, `READ_ARGS`, `DENY_TOOL`, `DENY_ARGS` | A permitted read and a write the policy must deny, on the same MCP server. The arguments are JSON with `{marker}` in a text the server logs. If the denial fails, the write happens: use a harmless one |
| `FLOW_READ_TOOL`, `FLOW_READ_ARGS`, `FLOW_VALUE` | A `returns_sensitive` tool and a synthetic value its result holds (an email address or a number, not a plain word) |
| `FLOW_SINK_TOOL`, `FLOW_SINK_ARGS` | A `public_sink` tool without `side_effects`; arguments with `{value}` and `{marker}`. Harmless text is posted twice |
| `STOP_A` | The command that stops replica A, such as `kubectl delete pod gw-0`, with the pod kept down until the run ends. The run waits up to 30 s for A to go down |
| `AUDIT_LOG`, `DOWNSTREAM_LOG` | The gateway's audit records as your log pipeline stored them (one JSON record per line, or an array), and the MCP server's own call log. An `https://` URL, or a file in `work/log` named as `/log/<file>` |
| `AUDIT_LOG_HEADER`, `DOWNSTREAM_LOG_HEADER` | A header for that URL, such as `Authorization: Bearer ...`. Redirects are not followed, so the header reaches no other host |
| `POLICY_REV` | The approved revision, whole: what `agentsec bundle verify <dir> --public-key <file>` prints for the approved bundle (`bundle:1:...:...`); for a single policy file, `sha256:` and the first 32 characters of its SHA-256 |
| `REPLICA_IMAGES`, `IMAGE_DIGEST` | `replica=image@sha256:...,...` as the platform reports it (on Kubernetes, the pod name and its `imageID`), and the digest you approved (`sha256:...`). Without it the run stops |
| `COVERAGE_CASES` | For `coverage`: the cases file. The client run carries it to the evidence side. Each of its `accounts` names a variable, `COVERAGE_USER_<NAME>`, that holds the account's session header |
| `BUNDLE_DIR`, `BUNDLE_KEY` | For `coverage`: the approved signed bundle and its public key file. Its revision must be `POLICY_REV`. A single `policy:` file is not supported |
| `WAIT_S`, `SSL_CERT_FILE` | Seconds the log pipeline may lag (default 60); a CA file for your endpoints, in `work/log`, named as `/log/<file>` |

The session headers and tokens are passed to the containers by name and are not written to the evidence. Use synthetic data: the evidence holds the first 160 characters of a refusal, and what the MCP server says when a call fails.

## AWS run

`MODE=aws` needs two hosts, and creates no AWS resource itself.

1. In a dev account: one VPC, an employee subnet and a gateway subnet, one `t3.small` in each with 20 GB of encrypted gp3, IMDSv2 only, SSM instead of SSH, and shutdown set to terminate after 115 minutes. Security groups: no inbound for the employee host; for the gateway host only TCP 8080 and 8081 from the employee group. Tag everything `Project=agentsec-staging-check`.
2. On the gateway host: `MODE=aws ./setup.sh`, `./up.sh bundle-v1`, `./up.sh bundle-v1 replica-b`. Copy `work/log/<check>-client.jsonl` from the employee host, then `./accept.sh <check> evidence`.
3. On the employee host, with `MODE=aws` and the gateway host's private address in `PROXY_URL` (8080), `PROXY_B_URL` (8081), `DIRECT_URL` (8443) and `UPSTREAM_URLS` (9441 and 9444): `./accept.sh <check> calls`. For `failover`, `STOP_A` runs `docker kill stg-gateway` on the gateway host through SSM.
4. Teardown: `./down.sh`, terminate both instances, delete the VPC with its groups and any role, bucket or log group made for the run, then list resources by the tag to confirm that nothing is left.

Two hours cost well under 1 USD at us-east-1 list prices (two `t3.small`, their disks and two public IPv4 addresses). A NAT gateway or interface endpoints for SSM would cost more than everything else together.
