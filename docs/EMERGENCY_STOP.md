# Emergency stop

How to stop a tool, an MCP server, a user or everything at the [gateway](GATEWAY.md) (Preview) during an incident, and how to find out what had already run.

## Pick the smallest stop

| Stop | Do this | Takes effect |
|---|---|---|
| Everything, now | Close the route at the identity proxy or load balancer, then stop the gateway replicas | New requests: at once. Running ones: see [what it does not undo](#what-a-stop-does-not-undo) |
| One user | Disable the account at the identity provider and end its session at the proxy | The user's next request the proxy refuses. With `proxy_jwt`, an assertion already issued works until it expires |
| One user or group, at the gateway | Add the user to the stop group, or publish a [stop entry](#stop-a-group) | Next request after the group claim changes, or after the bundle loads |
| One tool | Remove it from every policy file that lists it, and publish | After the bundle loads |
| One MCP server | Remove it from `mcp:` in every group entry, and publish. If the server itself is compromised, also cut its network route | After the bundle loads |
| One model | Remove it from `models:` in every entry. An entry with no `models:` key allows all, so add the list | After the bundle loads |

"After the bundle loads" is per replica: on the first request that reaches it once `bundle.reload_interval_s` (default 10 seconds) has passed, plus the time your platform takes to deliver the files. A mounted Kubernetes ConfigMap can take a minute or more. With `reload_interval_s: 0`, or with a single `policy:` file instead of a bundle, nothing reloads: restart the gateway.

If you are not sure which tool or user is involved, stop everything first and narrow it later.

## Before you need it

- Run the gateway with a [signed bundle](GATEWAY.md#per-group-policy-with-signed-bundles) and a `state_file`, so an old bundle cannot undo a stop.
- Decide who may sign at 3 a.m. and check that they can reach the signing key. The stop is only as fast as this step.
- Keep the stop entry below in the bundle from the start, and create its group at the identity provider. Stopping a user is then a group change, with no signing.
- Keep groups in `mode: enforce`. In `mode: monitor`, or under a tool policy with `profile: monitor`, a tool removed from the policy is still let through on the model path. `/mcp` enforces either way.
- Rehearse in staging, and time it from the decision to the first refused call on the last replica.

## Stop a group

The first entry that names one of the user's groups wins, so put this one first:

```yaml
# manifest.yaml
group_policies:
  - group: agentsec-stopped
    tools: policies/none.yaml   # version: 2, tools: {}
    models: []
    mcp: []
    mode: enforce
  # ... your other entries
```

Members can still sign in, but see no model and no tool. To stop a whole existing group, add the same entry with that group's name.

## Publish the stop

1. Edit the bundle and raise `revision`. The gateway refuses a bundle that is not newer.
2. Sign and verify it, then deliver it to every replica the way you deliver any bundle:

   ```bash
   agentsec bundle sign bundle --key file:/secure/bundle-signing.pem
   agentsec bundle verify bundle --public-key /etc/agentsec/bundle-signing.pub
   ```

3. Check every replica, not one: [compare them with the signed bundle](GATEWAY.md#compare-the-replicas-with-the-intended-policy). Each must report the new revision.
4. Try the stopped call with a test account, and check that it is refused.

A `gateway_bundle_rejected` record means that the replica refused the new bundle and still enforces the old one. Its `reason` says why.

## What a stop does not undo

- **A call already sent.** A request runs to its end under the policy it started with. An MCP call the gateway has sent may complete at the upstream even if you stop the gateway, and its answer is lost.
- **A call waiting for a person.** With [`approvals`](GATEWAY.md#approvals), the policy is checked again after the answer. If the bundle changed in the meantime, the call is not sent and `gateway_approval_void` is logged.
- **A tool the client runs.** On `/v1/chat/completions` the gateway withholds tool calls from the model's answer. It cannot stop a call it has already let through, or a tool the client starts on its own. Revoke the credential that tool uses.
- **Another route.** A stop covers what goes through the gateway. If the network lets a client reach an MCP server directly, this does not stop it ([check](GATEWAY.md#check-that-nothing-can-go-around-the-gateway)).
- **Coding agents, LiteLLM, and code that uses `ToolGuard`.** These have their own policy files. For decisions behind a PDP, change the policy there ([PDP.md](PDP.md)).

## Find out what ran

Keep the audit file of every replica before you restart or replace anything, and verify its chain ([AUDIT.md](AUDIT.md)).

| Question | Look for |
|---|---|
| When did each replica start to enforce the stop? | `gateway_bundle_loaded` with the new `policy_rev`, per `replica_id` |
| Which calls ran to the end? | `gateway_mcp_call` with `action: allow`, by `actor` and `data.tool` |
| Which calls may have run without an answer? | `gateway_mcp_upstream_error` (`sent: true` if an approved or cancelled call had gone out). Also a `tool_decision` with `action: allow` for an MCP tool and no outcome record after it, for example because the replica was killed. Check these in the upstream's own log |
| What was refused after the stop? | `gateway_mcp_call` with `action: block` |
| Which calls did the client run itself? | The gateway only sees that it let the model's call through (`tool_decision`). Ask the system the tool writes to |

Then rotate every credential that the stopped tool or server could read.

## Start again

Fix the cause, then publish the normal policy as a **new, higher** revision. Re-publishing the old bundle is refused as a rollback. A stop does not clear what the gateway recorded about a user's `/mcp` session (taint, data flow), and a new session does not either. Leave it unless it gets in the way; [STATE.md](STATE.md) shows how to clear it for one user.

## What was tested

`tests/test_emergency_stop.py` signs a new bundle while two users are connected and checks that the next call to a removed tool, to a removed MCP server and by a stopped group never reaches the upstream, while the other group's calls still do. Propagation time on your platform is yours to measure.
