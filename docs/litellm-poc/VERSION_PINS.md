# LiteLLM POC: version pins

How the POC pins LiteLLM and agentsec together, and keeps them pinned. Operator guide: [LITELLM.md](../LITELLM.md). Rollout steps: [ROLLOUT_RUNBOOK.md](ROLLOUT_RUNBOOK.md).

## The pin set

Every item is pinned by digest, exact version or commit. No `:latest`, no ranges, no floating tags.

| Item | Pin | Source of truth |
|---|---|---|
| LiteLLM base image | `ghcr.io/berriai/litellm:v1.113.7@sha256:ff3f28debaf58575d18ea8fa4a096a32e583ad821bd0063788f4de7ad61946df` | The table in [LITELLM.md, Supported versions](../LITELLM.md#supported-versions); the `LITELLM_IMAGE` default in `examples/litellm/docker/Dockerfile` |
| LiteLLM version string | `1.113.7` | `litellm._version.version` inside the image |
| agentsec | `v1.2.0` (0.21.0 is the first release that contains `fc87e74`, PR 243). See below. | The tag you build from |
| `agentsec-litellm` image | The digest of the image you build from `examples/litellm/docker/Dockerfile`, in your registry | Your build output |
| Build stage image | `python:3.13-alpine@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e` | The Dockerfile |
| Wheel build tools | `requirements/requirements-release-tools.txt`, installed with `--require-hashes` in the Dockerfile | The repository |
| LiteLLM's own Python dependencies (PyYAML, jsonschema, and the rest) | Whatever the base image digest holds | The base image |
| Policy, DLP, config files | SHA-256 of each file, compared at start (see [Stopping drift](#stopping-drift-in-your-deploy)) | Your deploy repository |

The image, the `[litellm]` extra and the CI lock all use `1.113.7`, the first 1.113 release with the fixes for GHSA-6g5v-v6mm-qqfv and three more LiteLLM advisories ([Supported versions](../LITELLM.md#supported-versions)). Earlier versions are refused. The 1.113.7 image carries meteorjson, not orjson.

### Which agentsec

agentsec 0.21.0 is the first release with what the POC needs: PR 243 (`fc87e74`, "Bedrock and self-hosted open coding model coverage") and the review-round fixes after it. 0.20.0 does not have it. 0.22.0 adds the fixes of review rounds 31-35 and the gaps after them, among them the LiteLLM plugin's reading of text tool calls (pythonic call lists, xLAM JSON and nine more vLLM call formats, tool name normalising). 0.23.0 adds `model pin`/`model verify`, `scan-config` `modelserver` findings and `probe-isolation --endpoint`, and does not change the LiteLLM plugin. 0.24.0 adds the fixes of review round 36 and the four review lanes after it (Dec 15-16), among them the plugin's reading of vLLM's Step3, Apertus, GigaChat 3 and LFM2 text tool calls, a CPU-time check deadline and MCP tool-poisoning checks. 0.25.0 adds the LLM-attack defenses of #290-#301 (retrieval policy, assistant-prefill refusal, more tool-result shapes read as tool results) and the Dec 18 review fixes (#325). 0.26.0 removes `model pin`/`model verify`. 1.0.3 moves the plugin to LiteLLM 1.113.7 and fixes the start-up of the LiteLLM Docker image. Pin the version in the table above.

What 0.20.0 lacks, checked against `git diff v0.20.0 fc87e74` and the 0.20.0 copy of `docs/LITELLM.md`:

- The "Amazon Bedrock", "Amazon SageMaker" and "Self-hosted open models" sections of the operator guide, and the tests behind them (`tests/litellm_e2e/fake_bedrock.py`, `fake_openai_compat.py`, `test_integration_litellm_bedrock.py`, `test_integration_litellm_local.py`).
- Bedrock CountTokens checks (the request, the count that comes back, error text), refusal of the `/bedrock` pass-through, Knowledge Base retrieval handling, and refusal of Agents and AgentCore deployments.
- S3 URIs in requests counted as remote attachments, and DLP on provider error text (`[agentsec:error_withheld]`, audit event `litellm_error_withheld`).
- Tool calls an open-weight model writes as text (Qwen3-Coder, Hermes, Mistral, GLM, Kimi, DeepSeek, gpt-oss), authorized like structured calls. `litellm_textcalls.py` does not exist in 0.20.0.
- Special-token checks per model family (Titan, Llama 3, DeepSeek and the rest of the table in LITELLM.md), and refusal of the `/vllm`, `/azure`, `/azure_ai` and `/nvidia_nim` pass-through routes.
- Fewer false refusals on coding traffic: URLs in answers, credential names with no value, weak injection signals in tool results audited instead of refused, a check budget that scales with request size.

Build from the release tag and pin the tag:

- Build from `v1.2.0` and label the image with the tag's commit (`docker build --label org.opencontainers.image.revision=<sha>`). An image built from a later `main` commit also reports 1.2.0 until the next release, so the version string alone does not name the source: pin the tag, or the commit if you build from one.
- The Docker path installs agentsec from the build context (`COPY src`, then a wheel), not from PyPI. The ghcr image of each agentsec release is the gateway (`agentsec serve`), not a LiteLLM image. There is no published `agentsec-litellm` image: you build it, so the digest you pin is yours.
- Docker end-to-end evidence on 1.113.7 (68 passed, 1 skipped) is dated 2026-12-24 and ran without an Enterprise license. Run the Docker e2e suite with your license, on the commit or tag you pin, before the POC relies on it (command in [LITELLM.md](../LITELLM.md#supported-versions)).

### Python dependencies and `--require-hashes`

`requirements/requirements-litellm.txt` is the CI lock. It holds `litellm==1.113.7`, `litellm-enterprise==0.1.92.post1`, `litellm-proxy==1.113.7`, `meteorjson==3.13.0` and the rest of the proxy's dependencies with hashes, plus pytest, mypy and the gateway extra. It does not hold agentsec. CI installs it, then agentsec with `--no-deps`:

```bash
python -m pip install --require-hashes -r requirements/requirements-litellm.txt
python -m pip install --no-deps --no-build-isolation -e .
```

- The Docker POC does not use this file at run time. Its LiteLLM dependencies come from the base image digest.
- For a pip-based deploy, treat the file as a reference: it carries dev tools. Make your own hash lock from `litellm[proxy]==1.113.7` the same way (`scripts/lock.py` shows the `uv pip compile --universal --generate-hashes` call), install it with `--require-hashes`, then install agentsec with `--no-deps`.

## Why they move together

- **The final-body gate wraps a LiteLLM method that is not a public hook.** agentsec wraps `Logging.pre_call` on the class, and wraps or reads several provider handlers (Ollama embeddings, Replicate chat, SageMaker TGI streams, the Bedrock CountTokens handlers). A LiteLLM change to any of them can leave a path the gate no longer sees.
- **A LiteLLM version agentsec was not tested with does not start.** Only `1.113.7` is in `TESTED_LITELLM`. On any other version, patch and rc releases included, the guardrail raises `AgentsecConfigError: agentsec: LiteLLM <version> is not a tested version (1.113.7); see docs/LITELLM.md`. The preflight refuses it the same way, so the container exits before LiteLLM starts. No setting overrides this. For example, `ghcr.io/berriai/litellm:v1.113.1` exists upstream and reports `1.113.1`: it would be refused.
- **`LITELLM_RUST_FIRST` or `_LITELLM_GATEWAY_SUPERVISED` set to any value (empty and `false` included) stops startup.** LiteLLM's Rust gateway serves requests with no Python, so no hook and no gate runs there. Do not set either variable in the task definition or the compose file.
- **agentsec checks LiteLLM's version string, not its digest.** A different image that reports `1.113.7` would start. Only your digest pin stops that.
- **The pins live in several files.** `LITELLM_PIN`, the lock, the Dockerfile and `TESTED_LITELLM` each name the version. They must change in one commit, or one of them tests something the others do not run.

## Upgrade procedure

### A new LiteLLM version

Do this in agentsec first, then in the deploy. The deploy does not move until agentsec lists the new version.

1. Read LiteLLM's release notes for the proxy, guardrail, router and provider handlers. Pull the new image by tag and record its digest (`docker buildx imagetools inspect <image>:<tag>`).
2. Re-check what agentsec wraps against the new source: `Logging.pre_call` and its callers (`llm_http_handler.py`, `openai.py`, the Rust Messages bridge), the handlers named in the `litellm_gate.py` docstring, the Bedrock CountTokens handlers, and `litellm._version.version`.
3. Change, in one commit:
   - `TESTED_LITELLM` in `src/agentsec/integrations/litellm_policy/constants.py` (add the new version; drop the old one once nothing runs it);
   - `LITELLM_PIN` in `scripts/build_litellm_dist.py` (the `[litellm]` extra installs `agentsec-litellm`, which carries this pin);
   - `requirements/requirements-litellm.in`, then `python scripts/lock.py litellm` to refresh the hash lock (needs `uv`, from `requirements/requirements-lock-tools.txt`; `--upgrade` also moves every transitive pin). A CI job fails if the committed lock differs;
   - the `LITELLM_IMAGE` default in `examples/litellm/docker/Dockerfile`, the table and the rollback example in `docs/LITELLM.md`, and the version mention in the `src/agentsec/integrations/litellm.py` docstring.
4. Run the in-process tests with the real proxy: `AGENTSEC_REQUIRE_LITELLM_PROXY=1 pytest --cov=agentsec --cov-fail-under=90`. Then the Docker e2e suite against the new image (`AGENTSEC_E2E=1 ... AGENTSEC_E2E_LITELLM_IMAGE='<image>@sha256:<digest>' python -m pytest tests/litellm_e2e -v`). CI also runs the Bedrock and self-hosted suites (`test_integration_litellm_bedrock.py`, `test_integration_litellm_local.py`).
5. Release agentsec (owner step). Rebuild `agentsec-litellm` from that tag, run the preflight and the monitor-mode soak in the runbook, then move the digest in the deploy.

This repository's Dependabot does not manage `requirements/`, so nothing proposes steps 3 and 4 for you.

### A new agentsec version

1. Read the `### Upgrade notes` of the new CHANGELOG section. Several entries change what is refused (for example, "a client-sent `api_base` or `base_url` is now refused").
2. Rebuild from the new tag with the same `LITELLM_IMAGE` digest. Confirm both versions (see "Check before deploy" below).
3. Validate your policy with the new version: `agentsec policy validate --strict <policy.yaml>`. Run the preflight with the production config.
4. Run it in monitor mode in a non-production task first and read the audit log. The new version may refuse traffic the old one passed.
5. Move the digest in the deploy. Keep the previous `agentsec-litellm` digest as the rollback target. The "Rollback" section of LITELLM.md goes to the base LiteLLM image and removes the guardrail. That is a different step. Use it only on purpose.

## Stopping drift in your deploy

- **Digest pins.** The task definition, compose file or Terraform names `<registry>/agentsec-litellm@sha256:<digest>`. The Dockerfile's `LITELLM_IMAGE` and `FROM` lines keep their `@sha256:`. Fail review on `:latest`, a bare tag, a missing digest, or an `entryPoint` (ECS) or `entrypoint:` (compose) override, which skips the preflight.
  - The shipped `compose.yaml` has a `build:` section and defaults to the unpinned tag `agentsec-litellm:local`, and its start command is `docker compose up -d --build`. In a deployed compose file, remove `build:`, set `image:` (or `AGENTSEC_LITELLM_IMAGE`) to the digest reference, and do not run with `--build`.
- **Build from a pinned source.** Build `agentsec-litellm` in CI from one tag or commit. Record the agentsec tag or commit, the LiteLLM base digest and the image digest in the build output (labels and a build log), so the pin table can be filled from it.
- **Keep update bots off the LiteLLM pins.** A bump that agentsec does not list is a refused start, not a safe update.
  - Dependabot, in `.github/dependabot.yml` (`ignore` takes `dependency-name`; use the name Dependabot shows on its PR for the image):

    ```yaml
    - package-ecosystem: "docker"
      directory: "/"            # the folder that holds your Dockerfile
      schedule: {interval: "weekly"}
      ignore:
        - dependency-name: "ghcr.io/berriai/litellm"
    ```

    Ignore rules also stop Dependabot security update PRs for LiteLLM. Dependabot alerts still appear. Keep alerts on, or watch LiteLLM's GitHub security advisories, and start the "new LiteLLM version" procedure from the alert, not from a PR to merge.
  - Renovate, in `renovate.json` (`packageRules`; every rule needs a matcher):

    ```json
    {
      "packageRules": [
        {"matchPackageNames": ["ghcr.io/berriai/litellm", "litellm"], "enabled": false}
      ]
    }
    ```

    To get PRs instead, replace `"enabled": false` with `"groupName": "litellm and agentsec"`, add the agentsec package or image to `matchPackageNames`, and block the merge until the e2e check passes. A grouped PR still fails at start if the versions do not match, so the check must run before merge.
- **This repository's Dependabot does not cover the example Dockerfile.** Its docker entry has `directory: "/"`, which is the root `Dockerfile` (the gateway). `examples/litellm/docker/Dockerfile` is in another folder, so its digests do not move on their own. Copy the pattern into your repository, not the file.
- **Check before deploy.** Run in CI, against the image digest you will deploy. `--entrypoint python` skips the preflight:

  ```bash
  docker run --rm --entrypoint python <image>@sha256:<digest> -c \
    "import importlib.metadata as m, litellm._version as v; print(v.version, m.version('ai-agent-security-toolkit'))"
  ```

  It prints, for example, `1.113.7 1.2.0`. The first must be in `TESTED_LITELLM`. The second is the package version string only: for a build from a commit after the release it is still `1.2.0`, so compare the image's revision label too.
- **Check at start.** Four checks. None replaces another:
  1. The container is running and stays up. A failed preflight, or an untested LiteLLM, exits non-zero with `AgentsecConfigError` in the log. When the image's own entrypoint runs (no `entryPoint` or `entrypoint:` override), a start is itself proof that the LiteLLM version is in `TESTED_LITELLM` and that `LITELLM_RUST_FIRST` is unset. An override skips the preflight, and LiteLLM can then start with the guardrail rejected.
  2. The log has no "WITHOUT this guardrail" line. Empty output alone proves nothing, so use it with check 1.
  3. Every audit file has a `litellm_start` record. The record holds `data.mode`, `data.files` (each policy, team policy and DLP file path with its SHA-256) and `data.warnings` (policy lint). It does not hold the LiteLLM version, the agentsec version or the image digest. Files are named by pid, a restart can reuse a pid, and the logger resumes the chain in the existing file, so one file can hold a `litellm_start` per restart. Read only the newest in each file. Compare `mode` with the expected one and each `files` hash with `sha256sum` of the file you deployed:

     ```bash
     for f in litellm-*.jsonl; do grep '"event":"litellm_start"' "$f" | tail -n1 | jq -c '{ts,data}'; done
     sha256sum policy.yaml dlp.yaml
     ```

     Check that each `ts` is after the deploy time. A hash that differs means the running policy is not the reviewed one. The keys are the container paths from `config.yaml` (`/etc/agentsec/policy.yaml`).
  4. The running image digest equals the pin. Ask the orchestrator (the ECS task, or `docker inspect`) after start, not the image. This is the only check that confirms the agentsec build.
- **Alarm on a missing `litellm_start`** after a deploy, and on a changed `files` hash with no change record. The metric filter for `litellm_start` is in [examples/litellm/aws/README.md, "Who reads the logs, and alarms"](../../examples/litellm/aws/README.md#who-reads-the-logs-and-alarms); a missing record after a deploy is a check (query 9 in the runbook), not an alarm.

## Pin table

Fill this in for each deploy and commit it with the deploy change. Keep the filled copy in your repository, not here.

| Item | Pinned value | Verified by | Date |
|---|---|---|---|
| agentsec release tag, or commit if unreleased | | `git rev-parse` of the build source | |
| agentsec version string in the image | | the check-before-deploy command | |
| Image revision label | | `docker inspect --format '{{ index .Config.Labels "org.opencontainers.image.revision" }}'` | |
| LiteLLM version string | | the same command | |
| LiteLLM base image digest | | `docker buildx imagetools inspect` | |
| `agentsec-litellm` image digest | | registry, then the running task | |
| Build stage image digest (`python:3.13-alpine`) | | the Dockerfile | |
| `requirements-release-tools.txt` | | git commit of the build source | |
| `policy.yaml` SHA-256 | | `sha256sum`; `litellm_start` `data.files` | |
| `dlp.yaml` SHA-256 | | `sha256sum`; `litellm_start` `data.files` | |
| `config.yaml` SHA-256 | | `sha256sum`; the preflight on this file | |
| `agentsec_mode` | | `litellm_start` `data.mode` | |
| Docker e2e result on this tag or commit | | `tests/litellm_e2e` output | |
| Previous `agentsec-litellm` digest (rollback target) | | registry | |
