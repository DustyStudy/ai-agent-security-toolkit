# LiteLLM end-to-end suite

Proves the agentsec plugin inside the real LiteLLM proxy image, through the normal request
path: client -> LiteLLM proxy (with agentsec) -> deterministic fake model. Each case checks
the HTTP status, the body, and what the model upstream actually received.

Opt-in: the normal `pytest` run skips it (`AGENTSEC_E2E` unset), so coverage and CI are
unaffected.

## What it starts

Compose project `agentsec-litellm-e2e` (`compose.yaml`), bound to `127.0.0.1:4010`:

- `litellm`: the image built from `examples/litellm/docker/Dockerfile` (`agentsec-litellm:e2e`),
  read-only root, all capabilities dropped, configs from `config/` mounted read-only, audit
  logs in the `audit` volume.
- `upstream`: `fake_upstream.py` (stdlib only). It answers the OpenAI chat, Responses,
  embeddings and Anthropic Messages wire formats, streamed or not. A `[[scenario:NAME]]`
  marker in the prompt picks the answer (clean text, a secret, tool calls, an error). It logs
  every request body, which the tests read to prove what reached the model.
- `db`: Postgres on tmpfs (keys and teams for the tenant tests).

## Secrets

- The master key, Postgres password and DLP fingerprint key are generated per run
  (`secrets.token_hex`) and written to an owner-only env file in a temp folder outside the
  repository. They are never printed; the last test asserts that none of them, nor the
  synthetic secrets the tests send, appear in `docker logs`, the audit files or the upstream log.
- The LiteLLM Enterprise license is read by compose only, from the env file named by
  `AGENTSEC_E2E_LICENSE_ENV_FILE` (keep it outside the repository). The test code never opens
  it. Without it the license test is skipped (a release run must not skip it).

## Run

From the repository root (Docker running):

```bash
AGENTSEC_E2E=1 AGENTSEC_E2E_LICENSE_ENV_FILE=/path/outside/repo/license.env \
  python -m pytest tests/litellm_e2e -v
```

Options:

| Variable | Effect |
|---|---|
| `AGENTSEC_E2E_SKIP_BUILD=1` | reuse an existing `agentsec-litellm:e2e` image |
| `AGENTSEC_E2E_KEEP=1` | leave the stack running at the end (default: `docker compose down -v`) |
| `AGENTSEC_E2E_PORT` | host port (default 4010) |

A run takes about 8 minutes plus the image build: several cases restart the proxy with
another config.

## LiteLLM behaviour observed live (v1.113.0-rc.1, Enterprise license)

- A pre-call refusal is the plugin's HTTP status on every route, streamed or not (400
  injection / dlp_input, 403 unsupported_route, 500 internal_error).
- A streamed answer refused after buffering: chat, completions and messages get HTTP 400 with
  an SSE-framed error and no content; **`/v1/responses` gets HTTP 200 with a single
  `response.failed` event** (LiteLLM's Responses stream error handling), still no content.
- A withheld non-streamed answer is a 200 passthrough reply ("A tool call was withheld by
  policy.", `finish_reason: content_filter` on chat). It carries no `x-litellm-call-id`
  header, so the tests find its audit records by the body `user` (recorded as end_user).
- `/guardrails/list` lists a config entry LiteLLM skipped; `x-litellm-applied-guardrails` is
  set on error replies only. Neither proves the plugin loaded.
- `general_settings.allowed_routes` is an exact-path allowlist that applies to the master key
  too: `/v1/assistants`, `/v1/messages/count_tokens`, `/v1/rerank` and `/key/generate` all get
  403 when not listed.
- Upstream errors put a deployment in cooldown (429 for later requests); the configs set
  `router_settings.disable_cooldowns` so one case cannot break the next.

## Configs (`config/`)

`config.yaml` is the main one; the others are variants and say what they change in their
first line: `config-dlp-block.yaml`, `config-monitor.yaml`, `config-timeout.yaml`,
`config-routes.yaml` (Enterprise `general_settings.allowed_routes`), `rollback.yaml` (no
guardrail, for the base LiteLLM image), and `bad-*.yaml` (invalid configurations the proxy must
refuse, plus the LiteLLM-level mistake it starts without the guardrail).

## Cases

| Area | Cases |
|---|---|
| Load | guardrail listed in `/guardrails/list`, `litellm_start` audit record, Enterprise license active (`/health/license` and Enterprise-only `admin_only_routes` enforced) |
| Allowed | chat, completions, messages, responses (streamed and not), embeddings |
| Request | prompt injection 400 and never upstream; secrets redacted before upstream; DLP block mode 400; tool definitions outside the policy removed before upstream; uncovered call type (`/v1/rerank`) 403 |
| Answer | output DLP redaction; a streamed answer that needs a change is refused before any content; allowed tool calls pass; denied tool calls withheld; a side-effect tool after a tool result (tainted history) withheld |
| Bypass | client opt-out fields; key metadata `opted_out_global_guardrails` / `disable_global_guardrails` |
| Tenants | two teams, same request: team A's policy allows a tool team B's does not; audit actor and team |
| Failures | upstream 500 clean; check time bound exceeded fails closed (500, upstream not called); monitor mode passes and audits |
| Lifecycle | restart keeps enforcing and the audit chain verifies across it; invalid configs refuse to start; rollback to the base image and roll forward |
| Hygiene | no generated or synthetic secret in logs, audit or upstream |
