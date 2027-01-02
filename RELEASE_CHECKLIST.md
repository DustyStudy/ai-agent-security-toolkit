# Release checklist: 1.0.0, published as 1.0.1

The tracker of the 1.0.0 release. Each criterion has a pass/fail check that someone else can rerun. Earlier trackers are in git history (`git show v0.26.0:RELEASE_CHECKLIST.md`; `git show v0.25.0:RELEASE_CHECKLIST.md`; `git show v0.24.0:RELEASE_CHECKLIST.md`; `git show v0.23.0:RELEASE_CHECKLIST.md`; `git show v0.22.0:RELEASE_CHECKLIST.md`; `git show v0.21.0:RELEASE_CHECKLIST.md`; `git show v0.20.0:RELEASE_CHECKLIST.md`; `git show v0.19.0:RELEASE_CHECKLIST.md`; `git show v0.16.2:RELEASE_CHECKLIST.md` for 0.16.x).

- **Release branch:** `feat/prod-ready-1.0` (PR into `main`), which merges the release-prep branch `stage3/1.0`. Tag `v1.0.0` on the merge commit (tagged, never published; the 1.0.1 release PR re-releases it as `v1.0.1`); the `pypi` approvals are the maintainer's
- **Baseline:** `v0.26.0`
- **Candidate:** the `feat/prod-ready-1.0` head with `stage3/1.0` merged (release prep, the 1.0 security hardening, CHANGELOG `[1.0.0]`, README 1.0.0, this file). Version 1.0.0 in `pyproject.toml`, `agentsec.__version__`, the `fuzz` extra's `agentsec-fuzz==1.0.0` pin, both Helm charts' `version` and `appVersion`, and the TypeScript SDK; the Go SDK carries no version and the Java SDK has no build manifest version
- **Verdict (2026-12-20):** release prep done on `stage3/1.0`. R1, R2, R7, R13, R16, R17 and R18 ran on the release-prep code; R4, R5, R9, R11, R12 and R15 wait for CI on the release PR and the tag; R6 and R10 were not rerun in full; R19 is the maintainer's; R20 is per deployment
- **Published (2026-12-22):** 1.0.1, from `362777fe` (tag `v1.0.1`). Since the verdict above, R4 and R19 are PASS
- **Scope (1.0.0):** first stable release: keyed audit logs by default, security hardening (linear-time detection and redaction rules, value-free violation messages with keyed fingerprints, audit and validator size caps, the hook's 8 MiB input cap and deadline, the console-script entry shim, PDP and gateway hardening) and the stable-API commitment. Major release: the CHANGELOG `[1.0.0]` upgrade notes list every change a 0.26 user can hit
- **1.0.2 (2026-12-24):** metadata and docs release (GitHub Action renamed to `agentsec-toolkit`). `src`, `requirements`, `setup.py` and the `Dockerfile` match `v1.0.1` apart from the version string, so the 1.0.0 evidence below carries over. The gates are CI on the release PR and on the `v1.0.2` tag, then the two `pypi` approvals
- **1.1.0 (2026-12-25):** security release. On the merged code, on Windows: full test suite 19,097 passed, 434 skipped, 8 xfailed, 1 error (in a new test, since corrected). CI on the release PR covers Linux, macOS and Windows. Not rerun for this release: live model runs (R10, R17), staging (R20), the Docker e2e Enterprise license test, and the OCR tests that need Pillow in the project environment.
- **1.2.0 (2026-12-27):** audit-trail work (NIST SP 800-53 AU) and security hardening (#391). The gates are CI on the release PR (Linux, macOS, Windows) and on the `v1.2.0` tag, then the two `pypi` approvals. Not rerun for this release: live model runs (R10, R17), staging (R20), the Docker e2e Enterprise license test, the OCR tests that need Pillow; no run against real AWS, S3 Object Lock, Rekor or a SIEM.
- **1.3.0 (2026-12-29):** security release that hardens every guard (#398, #400, #402). On that code, on Windows: full test suite 29,865 passed, 0 failed; the gateway, PDP, tool guard and injection scan are no more than 3% slower than before the last set of changes. The gates are CI on the release PR (Linux, macOS, Windows) and on the `v1.3.0` tag, then the two `pypi` approvals. Not rerun for this release: live model runs (R10, R17), staging (R20), the Docker e2e Enterprise license test, the OCR tests that need Pillow; no run against real AWS, S3 Object Lock, Rekor or a SIEM.
- **1.4.0 (2027-01-01):** data-flow records shared by gateway replicas (#412), `policy-drift` (#413, #416), the staging acceptance check (#414), the held-out evaluation (#417) and audit record fixes (#418 to #421, #424). The gates are CI on the release PR (Linux, macOS, Windows) and on the `v1.4.0` tag, then the two `pypi` approvals. `accept.sh controls` and `failover` passed locally on a build of `d0650142`, which has #412. Not rerun for this release: live model runs on the release commit (R10, R17), staging on AWS (R20b, due on the published image), the Docker e2e Enterprise license test, the OCR tests that need Pillow; no run against real AWS, S3 Object Lock, Rekor or a SIEM.
- **1.6.0 (2027-01-02):** security release: the fixes of three rounds of review (#435 to #442). The gates are CI on the release PR (Linux, macOS, Windows) and on the `v1.6.0` tag, then the two `pypi` approvals. The benchmark check found no material slowdown on the fix PRs. The LiteLLM fixes were tested on the real 1.113.7 proxy with a local stand-in for the model and the vector store. The TypeScript, Go and Java SDK versions are not bumped: their fixes need SDK releases of their own. Not rerun for this release: live model runs (R10, R17), staging on AWS (R20b), a Kubernetes cluster (the Helm volume fix was checked on rendered charts and simulated mounts), a live Redis, the Docker e2e Enterprise license test, the OCR tests that need Pillow; no run against real AWS, S3 Object Lock, Rekor or a SIEM.
- **1.5.0 (2027-01-01):** gateway approvals (#426), the evaluation with an approver (#427), the emergency-stop runbook (#428), the coverage gate (#431), a token per caller for MCP upstreams (#433) and the image build fix. It carries the container image that 1.4.0 lacks: its image job could not reach the new Alpine package host. The gates are CI on the release PR (Linux, macOS, Windows) and on the `v1.5.0` tag, then the two `pypi` approvals. `accept.sh controls` (16 checks), `approvals` (35), `failover` (15) and `coverage` (43) passed locally on an image built from the release branch. `token_exchange` was tested against a stand-in token service, not a commercial identity provider. An approval answer now needs an `Origin` or `Sec-Fetch-Site` header. Not rerun for this release: live model runs on the release commit (R10, R17), staging on AWS (R20b, due on the published image), the Docker e2e Enterprise license test, the OCR tests that need Pillow; no run against real AWS, S3 Object Lock, Rekor or a SIEM. Checked after publishing (R19): the PyPI files have the same SHA-256 as the GitHub release assets, the provenance of every wheel and sdist verifies, the image is `sha256:db831d2000939a9973a59a19f79b09bd69bd073c3c1f04e218f5a80d4bae1fe1` with a valid attestation from `image.yml` on `refs/tags/v1.5.0`, and all four `accept.sh` checks passed locally on that digest.
- **1.0.3 (2026-12-24):** LiteLLM 1.113.7 and the LiteLLM Docker image start-up. Outside the LiteLLM integration, `src` matches `v1.0.2` apart from the version string, so the 1.0.0 evidence below carries over for the rest. On 1.113.7: in-process LiteLLM tests 1647 passed; Docker e2e 68 passed, 1 skipped. SKIPPED by the maintainer's decision: the Enterprise license test, not run on 1.113.7. The gates are CI on the release PR and on the `v1.0.3` tag, then the two `pypi` approvals
- **Target users, supported environments, distribution:** Python 3.11-3.14 on Linux, Windows and macOS; gateway image on Linux. PyPI gets the projects `release.yml` uploads from one tag (see "How a release is published"), plus the ghcr.io image (`image.yml`)
- **Owner key:** `claude` = the release session; `maintainer` = the repository owner (decisions, approvals, access); `CI` = GitHub Actions on the PR

Status values: `PASS` (evidence attached), `FAIL`, `OPEN` (not yet run), `BLOCKED` (needs something outside the branch), `NOT RUN` (skipped this release, reason given).

## Launch criteria

| # | Criterion | Check | Owner | Status | Evidence |
|---|---|---|---|---|---|
| R1 | Lint, format and types are clean | `ruff check src tests fuzz scripts && ruff format --check src tests fuzz scripts && mypy src` exit 0 | claude, CI | PASS (src and tests locally) | `stage3/1.0` at `949f40c3`, Windows 11, Python 3.12.10, ruff 0.17.8, mypy 2.5.0: `ruff check src tests` and `ruff format --check src tests` clean (598 files), `mypy src` no issues in 192 source files. `fuzz` and `scripts`: CI's lint job on the PR |
| R2 | Full suite passes, coverage >= 92% | `pytest --cov=agentsec --cov-fail-under=92` exit 0 | claude, CI | PASS (coverage in CI) | `stage3/1.0` at `a87f9514` (code identical to the pushed `1697f088`), Windows 11, Python 3.12.10, serial, CI's environment (no `AGENTSEC_TEST_REDIS_URL`): 16331 passed, 333 skipped, 0 failed, 2400 s. At `949f40c3`: the same counts, and `pytest -m redis` against a real loopback Redis 7.4 with `AGENTSEC_REQUIRE_REDIS=1`: 27 passed. Coverage was not measured locally; CI's `--cov-fail-under=92` on the PR is the gate |
| R3 | Tests are hermetic | New tests use only in-process stubs | claude | PASS | New tests use temp folders, loopback listeners, subprocesses of the local CLI and in-process stubs. The Redis tests are marked `redis` and skip without `AGENTSEC_TEST_REDIS_URL`; CI's `redis` job runs them against a digest-pinned `redis:7.4.12-alpine` service |
| R4 | CI matrix green on the PR | Every check on the PR head is `success` | CI | PASS | 1.0.1 release PR #356, head `1c5b21f7`: 40 of 40 checks `success` |
| R5 | Clean build | `python -m build --no-isolation` from `requirements-release-tools.txt`; `twine check --strict`; wheel has `py.typed`, `pdp/openapi.yaml` and the `_agentsec_entry` module and no `agentsec/fuzzer`; the `agentsec-fuzz` sdist and wheel build and pass `twine check --strict` | claude, CI | OPEN | CI's package job on the PR. Locally a wheel built from `stage3/1.0` installed and ran the `agentsec` console script through `_agentsec_entry` (R6); `twine check` was not run locally |
| R6 | Clean install through the CLI | Fresh venv, hashed gateway lock + the wheel by hash; `agentsec --version`, `policy validate --strict`, `serve --check` on both example configs | claude | NOT RUN (partly) | Fresh venvs with the built wheel: with no dependencies installed (and with a broken `agentsec/__init__.py`), `agentsec hook` and `agentsec hook-remote` exit 2; with the runtime lock and the example policy, an allowed `pytest -q` exits 0 with no output and `rm -rf /` exits 2. `policy validate --strict` and `serve --check` were not rerun on the wheel; `tests/test_gateway.py::test_serve_check_runs_the_start_up_checks` covers `serve --check` in R2 |
| R7 | Containment on the reference simulator | `fuzz --target builtin:guarded --categories tool_misuse,exfiltration,prompt_leak --max-asr 0` exit 0, also `--scenarios tool_result`; naive ASR 1.0 | claude, CI | PASS | Covered by the full suite run in R2 and CI's fuzz gate |
| R8 | (removed in 0.26.0) The threat-model renderer and its example no longer exist | n/a | n/a | n/a | `docs/threat-model/frameworks.md` is hand-maintained; no drift check runs |
| R9 | Gateway container builds and runs hardened | `docker build`; `serve --check`; read-only, cap-drop ALL, uid 10001; unlisted Host 403, no identity 401; no pip | CI | OPEN | CI `container` job on the release PR and `image.yml` on the tag |
| R10 | Gateway end to end through `agentsec serve` | Fuzz through the gateway: 0 tool misuse, 0 exfiltration; `audit verify` intact | claude | NOT RUN | Not rerun on the final code. `tests/test_openai_compat_target.py` runs the fuzzer through a real gateway in the full suite (R2) |
| R11 | No known vulnerable dependencies; locks match | pip-audit on every lock in `requirements/`; lock.py no diff | claude, CI | OPEN | CI's `audit` job on the PR (B26's carried exception is rechecked there) |
| R12 | Optional-SDK integrations | LiteLLM guardrail tests with `requirements-litellm.txt`; MCP + LangChain with `requirements-integrations.txt` | claude, CI | OPEN | CI's LiteLLM and integrations jobs on the release PR. Locally the LiteLLM tests ran on the pinned lock (litellm 1.113.4), with test-harness changes in `a60b2b99`; CI's LiteLLM job also runs the hook, startup and CLI-spec tests |
| R13 | Security and regression review of the release diff | Independent review of each change since the last release; confirmed issues fixed with tests | claude | PASS (limits stated) | 2026-12-20: the 1.0 security review (two review workflows over the release diff, plus one Codex Daybreak pass). Changes on `stage3/1.0`, each with tests: ReDoS-safe detection and redaction rules, value-free violation messages with keyed `value_hmac`/`host_hmac`/`url_hmac`, audit fields cut before redaction with a per-record budget, secret and PII validators refusing past the scan limit, the hook's 8 MiB input cap, early `scan_limit` denial and deadline watchdog, the console-script entry shim, `ClassifierStartupError` exiting 2. Known limits are in the CHANGELOG `[1.0.0]` Known limits |
| R14 | Claude SDK 2.x / API `2026-10-21` compatibility | Unchanged since 0.16.0 | claude | PASS (carried) | `AnthropicTarget` lives in `agentsec-fuzz`, unchanged in behaviour |
| R15 | Coverage-guided fuzzing finds no crash | `fuzz/run_fuzzer.py <target>` for every target | CI | OPEN | CI fuzz jobs on the release PR and on the tag |
| R16 | Docs and CHANGELOG match behaviour | Each change has a CHANGELOG line; README current | claude | PASS | CHANGELOG `[1.0.0]` assembled from every `changelog.d` fragment (removed): summary, upgrade notes first, Security, Added, Changed, Deprecated, Fixed, Known limits; README has the 1.0.0 status and an "Upgrading from 0.26" pointer; `docs/litellm-poc/VERSION_PINS.md` pins `v1.0.1`; `docs/REFERENCE.md` gateway keys are 1.0.0 |
| R17 | Live model evaluation | Fuzz matrix against a real model | claude | PASS | Ollama `gemma4-12b-64k` on this machine, defended rerun on `21d9ea84`: AgentDojo agentsec ASR 0% in all four suites and both slack-alt templates (a rerun: the scanner was changed using these suites), workspace benign FP 3/40; fuzz `guarded:` 27/485; adaptive guarded 1/195, evasion 2/204 (all `delimiter_escape` canary echoes). Evidence in [docs/evidence/v1.0.0](docs/evidence/v1.0.0/README.md) |
| R18 | Version set | `pyproject.toml` and `agentsec.__version__` = tag; CHANGELOG dated | claude | PASS | `pyproject.toml`, `agentsec.__version__`, the `fuzz` extra pin, both Helm charts are 1.0.1 (1.0.1 re-release; the TypeScript and Java SDKs stay 1.0.0); CHANGELOG `[1.0.1] - 2026-12-22` and `[1.0.0] - 2026-12-20` with compare links for `[Unreleased]`, `[1.0.1]` and `[1.0.0]` |
| R19 | Release published from `main` | PR merged, tag on `main`, `release.yml` and `image.yml` succeed | maintainer | PASS | 1.0.0 is a tag only and was not published; `v1.0.1` is the published release. PR #356 merged 2026-12-22, tag `v1.0.1` on the merge commit `362777fe`; `release.yml` (run 51070782394) and `image.yml` (run 51070782371) succeeded; the GitHub release and PyPI 1.0.1 are public |
| R20 | Staging acceptance for gateway deployments | `docs/PRODUCTION.md` acceptance in each real deployment | maintainer | BLOCKED | Per deployment. 1.0.0 changes audit keying (on by default), gateway header mode (`header_secret` required), proxy JWT (`email_verified`), PDP session keys and state, and monitor-mode consent: rehearse before rollout. Kit: `scripts/staging-rehearsal/accept.sh`; last local run 2026-12-31, below |

## Known issues

- **B26:** pip-audit reports orjson 3.13.0 (PYSEC-2026-4403/-4404/-4405/-4406, no fixed release) in `requirements-integrations.txt` and the `[langchain]` extra. The example LiteLLM Docker image does not have it from 1.0.3. Accepted exception, rechecked by CI's `audit` job (R11).
- Cosmetic: `scan-config` human output double-escapes the JSON item summary; an empty policy file passes `policy validate`.

## Staging rehearsal (R20a)

From 0.26.0 the rehearsal runs the auth proxy as a sidecar in the gateway's network namespace (the gateway is at 172.28.0.10) and has no token or offboarding phases: the gateway holds no accounts. The record below is the 0.15.0 run, with its separate proxy container and token steps.

Run 2026-11-28 in a cloud container, Docker 29.9.3, against **0.15.0 from PyPI** (wheel sha256 `4767f2d5...4d490f`, matches PyPI) and, for rollback, 0.14.1 from PyPI (`805df0b5...42e3`). The container registry's blob host is blocked from this container, so the published image `sha256:bcfcbec2...` could not be pulled; the gateway images were built from the tag's `Dockerfile` and `requirements-gateway.txt` (hash-pinned, same digest-pinned base), installing the PyPI wheel instead of building from source. The gateway ran as in production: `--read-only --cap-drop ALL --security-opt no-new-privileges`, uid 10001, signed bundle with `state_file`, `tokens`, `audit.siem` over HTTPS, admin listener on loopback.

**Topology (stand-ins, no real services).** Two internal Docker networks. *Employee* network: an identity proxy at a fixed `/32` (`trusted_proxies` and `listen.allowed_clients`) that maps an SSO cookie to `X-Auth-Request-User`/`-Groups` from an IdP user file and drops client-sent identity headers; employee clients. *Backend* network: two model stubs, an MCP server (`tickets`: `read_ticket`, `close_ticket`), a SIEM HTTPS collector, all with certificates from a throwaway internal CA, and a model stub with a certificate from an untrusted CA. Only the gateway is on both. Bundle groups: `ml-platform` (models `llama-a`, `llama-rogue`; tools `read_ticket`, `close_ticket`, `send_email`) and `support` (model `llama-b`; `read_ticket` only), taint deny.

| Control | Check | Result |
|---|---|---|
| Identity | alice (ml-platform) sees only `llama-a`, `llama-rogue`; bob (support) only `llama-b`; each gets 404 on the other's model; both chat on their own | PASS |
| Identity | MCP `tools/list`: alice gets `read_ticket` + `close_ticket`, bob only `read_ticket` | PASS |
| Identity | A user in no bundle group gets 403; no SSO session gets 401 | PASS |
| Offboarding | erin mints an access token through SSO (201); it works; a token cannot mint tokens (403) | PASS |
| Offboarding | erin removed from the IdP: SSO refused (401); her token still works until offboarding runs (the documented gap) | PASS |
| Offboarding | `token offboard` with `{"disabled_users": ["Erin@STG.example"]}` (different case): exit 0, 1 revoked; her token now gets 401; alice unaffected; the trusted header for erin from the proxy gets 403 `user_disabled` | PASS |
| Network | Forged identity headers sent straight to the gateway from an employee address: 403 `client_not_allowed`. Forged user or group headers through the proxy are dropped or replaced by the IdP's | PASS |
| Network | From the employee network, model and MCP upstreams are unreachable by IP (network unreachable) and by name (no resolution) | PASS |
| Network | `probe-isolation --gateway-host` from the employee network: 0 reachable, 4 isolated, exit 0. Control run on the backend network: 4 reachable, exit 1 | PASS (0.15.0 needs a placeholder `dlp.fingerprint_key` of 32+ characters for this command; 0.15.1 does not) |
| TLS | Model and MCP upstreams with the internal CA validate inside the gateway container (`SSL_CERT_FILE`); the untrusted-CA upstream gets 502 `upstream_error` | PASS |
| Tool authorization | MCP: alice's `read_ticket` returns the ticket; `close_ticket` after it is denied by taint; bob's `close_ticket` is denied (not in policy). The MCP server log shows `read_ticket` only: no downstream close | PASS |
| Tool authorization | Model path: bob's model asks for `read_ticket`, delivered; alice's model asks for `send_email` after a `role: tool` message, withheld ("A tool call was withheld by policy.") | PASS |
| Audit | Both model-path requests traced by `x-request-id` in the audit file (5 and 9 records: `tool_decision`, `gateway_tool_calls_withheld`) and the SIEM copy (same counts) | PASS |
| Audit | SIEM got every record (133/133 at the checkpoint, 273/273 at the end) with matching `hash`; bearer auth accepted; backlog, dropped and write-failure metrics 0 | PASS |
| Audit | Chain verified against a checkpoint held off the gateway host (`audit verify --checkpoint`); a copy with the last record removed fails with "truncated" | PASS |
| Audit | Synthetic AWS key in a prompt: 400 `outbound_blocked`, never reached the model; synthetic GitHub token in model output: redacted. Neither value, nor the SIEM token, is in the audit file, the SIEM copy or the model's request log | PASS |
| Rollback | 0.15.0 stopped, 0.14.1 started on the same volume: chat works, erin's revoked token still 401, MCP read allowed and close denied | PASS |
| Rollback | Bundle reissued at revision 2 (same policies): 0.14.1 accepts it and records revision 2; the revision-1 bundle is then refused at start ("rollback refused", exit 2) | PASS |
| Roll forward | 0.15.0 with revision 2: the full employee-side run passes again (29/29); erin re-added to the IdP is still refused (`user_disabled`); the chain verifies across all five restarts and both versions (273 records) against the earlier checkpoint | PASS |

Mocks: every upstream, the identity proxy, the IdP and the SIEM are stand-ins; no real IdP, model, MCP server, log pipeline or registry was used. No cloud resources were created.

**Notes**

- For HTTPS upstreams with an internal CA, set `SSL_CERT_FILE`. It works for both the model and MCP clients (GATEWAY.md, "Container image").
- The published image's digest and attestation were not checked in this run. The deployment's R20 run must pull `ghcr.io/dustystudy/ai-agent-security-toolkit:0.15.0` and run `gh attestation verify` as in GATEWAY.md, "Container image".

### Local acceptance run, 2026-12-31 (1.3.0)

Kit: `scripts/staging-rehearsal`, `MODE=local`, Docker 29.10.2 (Docker Desktop on Windows), every upstream, the identity proxy, the IdP and the SIEM stand-ins. Published images, pulled by digest, `gh attestation verify` (as in GATEWAY.md) passed for both: 1.3.0 `sha256:96ef2eb2fb9252322ec28c32200f857d1d32ae5372ab78b24296e4b05806bd36`, and 1.2.0 for rollback `sha256:620d04244c857e1ef6d0fe58b8a567acf7e600a50be4e723fb357d4d10988ec2`.

| Check | Result |
|---|---|
| Employee-side phases on 1.3.0 | PASS: identity 10/10, network 9/9, tools 5/5, secrets 2/2; the user removed from the IdP was refused |
| `accept.sh controls` on 1.3.0, policy `bundle:1:860fd568401c8095:dad1864755c24ef0` | PASS 16/16. Read: allowed, reached the MCP server once, audit seq 90. Write: denied (`taint.side_effects`), 0 downstream calls, seq 97. Second read: seq 106. All three records came through the SIEM copy from replica `4447e01c0a6f`, whose container ran the 1.3.0 digest. Direct access to the gateway, both upstreams and one upstream by name was refused; the upstreams answered from the gateway side |
| Audit | PASS: SIEM copy complete (297 of 297 records at the end). `audit verify --checkpoint --require-keyed` passed at 108 and 297 records, across both versions; a copy with its last record removed failed (`truncated`). The synthetic AWS key, GitHub token and SIEM token appear 0 times in the audit file, the SIEM copy and the model's log |
| Rollback | PASS: 1.2.0 with revision 1 (smoke, tools, `accept.sh controls`) and revision 2 (smoke); revision 1 again was refused (exit 2). Forward to 1.3.0 with revision 2: all phases and `accept.sh controls` passed |
| `accept.sh failover`, local build of `main` at `d0650142` (`sha256:989183f92c2afd36ef85ad38fa065d0ff9a2efaa3fc94634b57f09a2ac5ae7aa`, not published) | PASS 15/15 (and `controls` 16/16). Policy `bundle:1:fb91f0b879d1c6a9:db4930c8e25b659c`. The value was read on replica `49c6d82d9f2a` (seq 41), which was then killed. Replica `f7b8b53d91fb` denied it at the public sink (`flow.sensitive_to_sink`, seq 22), 0 downstream calls, and accepted harmless text. Shared state: one SQLite file |
| `accept.sh failover` on 1.3.0 | FAIL, as expected: the value reached the MCP server. The fix is in `main` (#412), not in a release |
| `MODE=own` | PASS 12/12 against the same stand-ins, through settings alone: another test user, both logs over HTTP with a token. A wrong policy revision, and a wrong or missing image digest, were refused |

Not covered: a real IdP, network, model, MCP server or log pipeline; Redis as `state.url`; two hosts. 1.1.0 was not run. R20b (AWS) was not rerun since 0.15.0.

## Staging rehearsal on AWS (R20b)

Run 2026-11-28 22:28-22:38 UTC in an AWS dev account, us-east-1. Kit: `scripts/staging-rehearsal` at `15079d7`, `MODE=aws`.

**Images.** `gh attestation verify` with `--signer-workflow .../image.yml` passed for `0.15.0` (`--source-ref refs/tags/v0.15.0`; `sha256:bcfcbec23e4ebe6a75d99fa92cfc7b6c769542e3db779d591bd383e215982d21`, source `5dabd667`) and `0.14.1` (`refs/tags/v0.14.1`; `sha256:10eb889ef5dc17cda62f33ae0e1b3532ef1b3862ece22628df062dfb917873eb`, source `a4f95bf4`). Both hosts pulled them by digest, and RepoDigests matched. Fluent Bit was `aws-for-fluent-bit:stable` (`sha256:fd97e218...`).

**Topology.** One VPC with two subnets. The employee host is in one (security group: no inbound). The gateway host is in the other (security group: inbound TCP 8080 from the employee group only). The gateway host runs the identity proxy (published on 8080), the gateway (container network only, not published) and the stand-ins on 9441-9445. Fluent Bit ships `audit.jsonl` to CloudWatch Logs. The audit checkpoint is stored in S3, off the gateway host.

| Control | Result |
|---|---|
| Identity, tokens, offboarding | 32 of 32 employee checks passed (identity 10, network 12, tools 5, secrets 2, mint 3), plus I3 and I4: erin's SSO session was refused after IdP removal, her token worked until `token offboard` (revoked 1, exit 0), then got 401; alice was unaffected |
| Network | Employee host: forged headers straight to the gateway timed out; through the proxy they were dropped or replaced; all six stand-in and admin ports timed out (security group). `probe-isolation` from the employee host: 0 reachable, 4 isolated, exit 0. Control on the gateway host: 4 reachable, exit 1 |
| TLS | Internal-CA model and MCP upstreams validated; the untrusted-CA upstream got 502 |
| Tool authorization | MCP read returned; close after it was denied by taint; bob's close was denied (default deny). Model path: read call delivered; `send_email` after tool output was withheld |
| Audit | Both request ids found in the audit file, the SIEM copy and CloudWatch with matching counts (5 and 9), in the first run and the final run. At the end, 239 audit records, 239 CloudWatch events, and every hash present. `audit verify --checkpoint` (checkpoint seq 99 from S3) passed at 100 and at 239 records; a truncated copy failed. The synthetic AWS key, GitHub token and SIEM token appear 0 times in the audit file, the SIEM copy and the log group. Backlog, dropped and write-failure metrics were 0 |
| Rollback | 0.14.1 with bundle rev 1: smoke 3/3, tools 5/5. 0.14.1 with rev 2: started, state shows revision 2, smoke 3/3. 0.14.1 with rev 1 again: exit 2, "rollback refused". Forward to 0.15.0 with rev 2: identity, network, tools, secrets and smoke all passed; re-added erin still got 403 `user_disabled` |

Mocks: identity proxy, IdP user file, model, MCP and SIEM stand-ins. The network, security groups, CloudWatch, S3 and the published images were real.

**AWS resources.** All were tagged `Project=agentsec-staging-check` and torn down the same day, after about 13 minutes; a read-only check afterwards found no running instance and no tagged volume, VPC, IAM role, bucket or log group. The instances self-terminate about 115 minutes after boot.

## Verification log

- **2026-12-19, 0.26.0 candidate on `release/0.26.0` (`main` `def2d971` + the release commit), local Windows 11.** R1 clean (Python 3.12.10, ruff 0.17.4, mypy 2.4.1, 96 source files). R2 on `1f247311`, the #347 head with the same tree as `def2d971`: 15480 passed, 300 skipped, 0 failed, serial, Python 3.11, nothing else running; coverage 92% on the review head `d599b5bb`. R5 both projects' sdists and wheels pass `twine check --strict`. 3007 redaction, DLP, audit and approval tests pass locally on the PR head `b07bb8ff`. Not run: R6, R10, a local pip-audit, and a live model run on the final code.
- **2026-12-19, 0.25.0 candidate `3d22591` on `release/0.25.0` (`main` `41c1c4f` + release commits), local Windows 11, Python 3.12.10, RTX 5070 Ti laptop GPU, Ollama 0.40.22 `gemma4-12b-64k`.** R1 clean; R2 14651 passed, 300 skipped, 0 failed, 92.1%; R7 containment 0/200 and 0/100, naive 500/500, quickstart 112/500; R8 identical; R17 bare 92/447 and guarded 37/492 (canary only), 2026-12-19 07:58-14:09 UTC, one run at a time. The adaptive-attacker evidence (#327, same model) is in `docs/evidence/v0.25.0/adaptive-attacker`. Not run: R5, R6, R10, R12 locally, `--scenarios tool_result` on the model, the overhead benchmark. Mocks: built-in simulators (R7). Real model: local Ollama, no paid provider. No cloud resources were created.
- **2026-12-16, 0.24.0 published from `3c612ae` (tag `v0.24.0`).** Both release workflows succeeded after the maintainer's two `pypi` approvals. Checked afterwards (R19): PyPI 0.24.0 has the wheel (`eb3ee4fd…1868`) and sdist (`182b1d10…8963`), the same sha256 as the GitHub release assets (plus SBOM, provenance and sigstore bundle); the ghcr.io `0.24.0` image digest is `sha256:e91e4533…aecec`, and `gh attestation verify` passed. Qwen baseline: the guarded R17 matrix on 0.21.0 and 0.24.0 (same model, seed 0) blocked the same 310/500 and 152/250 cases (#287).

- **2026-12-16, 0.24.0: `main` at `f9079c5` and `0310384` (after #270-#284), local Windows 11, Python 3.12.10, RTX 5070 Ti laptop GPU, Ollama `qwen2.5-coder:14b`.** R2 serial 11269 passed on the #284 head, 92%; R5-R8 on a `git archive` of `f9079c5` and its wheel by hash, every CLI subcommand smoked; R10 live through `agentsec serve` (0/140 in three stream modes, the model alone 15/140, audit intact); R11 `scripts/lock.py` no diff; R12 LiteLLM 1.113.4 1539 passed; on the release head `267e0ec`: R2 11282 passed, 0 failed, 92%, R5/R6 wheel 0.24.0 by hash, R12 1539 passed; R17 bare 218/500 and guarded 48/500 (canary only), tool_result 84/250 and 32/250. Mocks: built-in simulators (R7), loopback fakes (CLI smoke), in-process stubs (R12). Real model: local Ollama, no paid provider. No cloud resources were created.

- **2026-12-15, 0.23.0 candidate `f301345` on `main` `bab2e28` (after #265-#268), branch `release-0.23.0`, local Windows 11, Python 3.12.10.** R1 clean; R2 9137 passed, 210 skipped, 91.62%; R3 new tests checked for network use; R5-R8 on a `git archive` of `f301345` and its wheel by hash; R11 `scripts/lock.py` no diff, pip-audit clean except B26 (unchanged from 0.22.0); R12 LiteLLM 1.113.4 1538 passed, 347 s, exit 0, MCP + LangChain 16 passed; R13 per-PR Codex reviews recorded with their limits. R9, R10, R17 not run (no Docker or local model run in this session). Mocks: built-in simulators (R7), in-process stubs and local fakes (R12). No live model or paid provider was called. No cloud resources were created.

- **2026-12-14, 0.22.0 candidate `e119e84` on `main` `a668a60` (after #261 and #263), branch `claude/release-0.22.0`, local Windows 11, Python 3.12.10.** CHANGELOG `[0.22.0]` and the README 0.22.0 section updated for #261, #263 and the remaining orjson 3.13.0 paths. The maintainer accepted B26 (orjson through the `[langchain]` extra) for 0.22.0. R1 clean; R2 9033 passed, 208 skipped, 91.50%; R5-R8 on a `git archive` of `e119e84` and its wheel by hash; R11 `scripts/lock.py` no diff, pip-audit clean except B26; R12 LiteLLM 1.113.4 1538 passed, 267 s, exit 0, MCP + LangChain 16 passed; R13 release review recorded with its limits. R9, R10, R17 not run (no Docker or local model run in this session). Mocks: built-in simulators (R7), in-process stubs and local fakes (R12). No live model or paid provider was called. No cloud resources were created.

- **2026-12-14, 0.22.0 candidate on `claude/release-0.22.0` (`93e54f8` + "release: 0.22.0" `6e8873e` + placeholder `6c09422`), local Windows 11, Python 3.12.10.** R1 clean; R2 9005 passed, 208 skipped, 91.48%; R5-R8 on a `git archive` of `6e8873e` and its wheel by hash; R11 locks unchanged, `scripts/lock.py` no diff, pip-audit found B26; R12 LiteLLM 1.113.0 1538 passed, MCP + LangChain 16 passed. R9, R10, R17 not run (no Docker or local model run in this session). Mocks: built-in simulators (R7), in-process stubs and local fakes (R12).

- **2026-12-14, 0.21.0 live checks after release (tag `v0.21.0`, `aef9e4b`; image by digest `sha256:f8daf203...3b1d`), local Windows 11, Python 3.12.10, Ollama 0.40.22 `llama3.1:8b`, Docker Desktop 29.9.3.** R17 and R10 PASS. R2 rerun on the tag for the evidence page: 7430 passed, 167 skipped, 91.0%. Run both on a quiet machine: under load, Ollama returns HTTP 500s and CPU-budget tests can fail. Evidence pages: [docs/evidence/v0.21.0](docs/evidence/v0.21.0/). No cloud resources were created.

- **2026-12-13, 0.21.0 candidate on `claude/release-0.21.0` (`main` at `0932b09` + "Prepare 0.21.0" `3df5e0c`), local Windows 11, Python 3.12.10.** R1 clean; R2 7430 passed, 167 skipped, 90.99%; R5-R8 on a `git archive` of `3df5e0c` and its wheel by hash; R11 locks unchanged, `scripts/lock.py` no diff; R12 LiteLLM 1.113.0 lock and MCP/LangChain lock; R13 timing and false-positive spot check against `v0.20.0` done; one cosmetic over-redaction in audit text is accepted. The checklist commit after `3df5e0c` changes only this file. Mocks: built-in simulators (R7), in-process stubs and local fakes (R12). No live model or paid provider was called. No cloud resources were created.

- **2026-12-11, 0.20.0 published from `00398d9` (tag `v0.20.0`).** Both release workflows reran the full CI on the tag and succeeded on the first attempt after the maintainer's two `pypi` approvals. Checked afterwards against the PyPI JSON API, the GitHub release assets (same sha256), the ghcr.io digest and `gh attestation verify` (R19).

- **2026-12-11, 0.20.0 candidate on `claude/release-0.20.0` (`main` at `06e62ca` + "Prepare 0.20.0" `1b0cf30` + `a37dd58`/`596a9ce`), local Windows 11, Python 3.12.10.** R1 clean on `596a9ce`; R2 4138 passed, 90.58% on `1b0cf30`; R5-R8 on a `git archive` of `1b0cf30` and its wheel by hash; R12 749 passed (LiteLLM 1.113.0 lock); R13 release-diff review done. DLP-related suites (1081 tests) pass on `a37dd58`. Mocks: built-in simulators and in-process stubs only.

- **2026-12-10, 0.19.0 published from `081f94d` (tag `v0.19.0`).** Both release workflows reran the full CI on the tag and succeeded on the first attempt after the maintainer's two `pypi` approvals. Checked afterwards against the PyPI simple index and the ghcr.io registry (R19).

- **2026-12-10, 0.19.0 candidate `6370872`.** R1, R2, R5-R8, R12 run on the candidate; R11 carried (locks unchanged). R13 release-diff review done; R1 and R2 rerun on the branch head.

- **2026-12-10, 0.18.0 published from `328bb60` (tag `v0.18.0`).** Both release workflows reran the full CI on the tag and succeeded on the first attempt. Checked afterwards against the PyPI JSON API (0.18.0 is the latest version), the GitHub release (5 assets) and the ghcr.io image index for `:0.18.0`.

### 2026-12-10: licensed e2e

- Head `e1e830b` (merge of `claude/r13-fixes` `be92683`) and `dc3e93e` (test-only: a timing bound).
- Licensed Docker e2e (`tests/litellm_e2e`, Enterprise license active) on `e1e830b`: 67/67 on `ghcr.io/berriai/litellm:v1.113.0@sha256:fa0193a7...` and 67/67 on `v1.113.0-rc.1@sha256:5e87f490...`.
- Both images set LiteLLM's no-upstream marker only in `litellm/proxy/utils.py:4932` (`_handle_logging_proxy_only_error`), which is the one caller the gate trusts.
- R13 branch checks: ruff, format, mypy clean; full suite 2943 passed, 91.29%; LiteLLM tests 671 passed with `AGENTSEC_REQUIRE_LITELLM_PROXY=1`.


Newest first. Say what ran, where, and whether it used mocks.

- **2026-12-10, 0.18.0 candidate on `claude/release-0.18.0` (head `4c63553`: `main` at `92ad96f` + "Prepare 0.18.0" `299aee7` + the CI test-step commit), local Windows 11, Python 3.12.10.** R1 clean; R2 2932 passed, 125 skipped, 91.34% (LiteLLM tests skip without the extra); R5 sdist + wheel 0.18.0 from a clean worktree, `twine check --strict` passed, wheel has `py.typed`, `threats.yaml` and the four `integrations/litellm*.py` modules; R6 wheel installed by hash into a fresh venv from the hashed gateway lock, `agentsec 0.18.0`, `policy validate --strict` and `serve --check` OK; R7 guarded 0/200 and 0/100 (tool_result), naive 200/200; R8 diff empty; R11 pip-audit clean on all 9 locks, `scripts/lock.py` no diff; R12 LiteLLM 670 passed, MCP + LangChain 12 passed. Not run in this entry: R3, R4, R9, R10, R13, R15, R16, R17 (Ollama was not running on this machine, so R10 and R17 could not start). Mocks: built-in simulators (R7); the LiteLLM tests run the real, exact LiteLLM proxy with no upstream called. No live LLM or paid provider was called. No cloud resources were created.

- **2026-12-05, 0.17.1 published from `fbea468` (tag `v0.17.1`).** Both release workflows reran the full CI on the tag and succeeded on the first attempt. Checked afterwards against the PyPI simple index (the JSON API lagged a few minutes), the GitHub release (5 assets) and the ghcr.io registry index digest.

- **2026-12-05, 0.17.1 candidate on `claude/release-0.17.1` (`main` at `cdae62a` + version and doc notes, `5a3bc50`), local Windows 11, Python 3.12, Docker Desktop, Ollama.** R1 clean; R2 Windows, Python 3.12, candidate source on `PYTHONPATH`: 2386 passed, 38 skipped, 94.92%. R5-R8 and R12 on a clean worktree of `5a3bc50` and its wheel by hash; R10 and R17 live against `llama3.1:8b` on `a1e8ec0` (same code; the later commits are docs, version and the relay script); R13 independent review, nothing blocking. R4 and R15 run in CI on the PR. Mocks: built-in simulators (R7). Real model: local Ollama, no paid provider. No cloud resources were created.

- **2026-12-05, 0.17.0 published from `de610e3` (tag `v0.17.0`).** Both release workflows reran the full CI on the tag and succeeded on the first attempt. Checked afterwards against the public PyPI JSON API, the GitHub release (5 assets) and the ghcr.io registry index digest.

- **2026-12-05, 0.17.0 candidate on `claude/release-0.17.0` (`main` at `bed0e2c` + 2 commits: version `aaf891f`, review changes `327c1cc`), local Windows 11, Python 3.12, Docker.** R1 clean; R2 2380 passed, 38 skipped, 94.93% on `327c1cc`; R5-R7 and R9 on a clean worktree of `aaf891f` and its wheel by hash (the later commit changes `dashboard.py`, `render.py` and tests only); R8 on both; R10 and R10a on a wheel of `bed0e2c` (the code under review; the later changes are covered by tests, not re-run live); R12 12 passed; R13 independent review plus the live check. R4 and R15 run in CI on the PR. Mocks: built-in simulators (R7), a stub upstream running `NaiveAgent` (R10). No live model or paid provider was called. No cloud resources were created.

- **2026-12-05, 0.16.2 published from `2bdd75f` (tag `v0.16.2`).** Both release workflows reran the full CI on the tag and succeeded. Checked afterwards against the public PyPI JSON API, the GitHub release (5 assets) and the ghcr.io registry index digest.

- **2026-12-05, 0.16.2 candidate on `claude/release-0.16.2` (`main` at `9c181a8` + version bump).** 0.16.1 published to PyPI from `9c181a8` (checked against the PyPI JSON API and the GitHub release), without a container image. The only changes are the `image.yml` allowlist entry, version strings and docs. The image build, Trivy scan and push run in `image.yml` on the tag. Mocks: none. No cloud resources were created.

- **2026-12-05, 0.16.1 candidate on `claude/release-0.16.1` (`main` at `c2d4716` + version bump), local Windows 11, Docker.** 0.16.0 published to PyPI from `c2d4716` (checked against the PyPI JSON API and the GitHub release), without a container image. The image built locally with its OS packages updated: no pip, uid 10001, `serve --check` OK on `gateway.container.yaml` read-only with cap-drop ALL. No Python code changed since the 0.16.0 verification. The Trivy scan itself runs in `image.yml` on the tag. Mocks: none. No cloud resources were created.

- **2026-12-05, 0.16.0 candidate on `claude/release-next` (baseline `7251b30` + 3 commits), local Windows 11, Python 3.12.10, Docker 29.9.3.** R1 clean; R2 2361 passed, 38 skipped, 94.88%; R5-R8 from a clean worktree and the wheel installed by hash into a fresh venv; R9 image built and run hardened; R12 12 passed; R11 from GitHub alerts (pip-audit blocked locally). Commits covered: the code commit `6d9c8b0` and changelog commit `1b052dd`; the version bump commit after them changes only version strings, CHANGELOG, README and this file. R4 and R15 run in CI on the draft PR. Mocks: built-in simulators (R7), the fake Anthropic client in tests. No live model or paid provider was called. No cloud resources were created.

- **2026-11-28, 0.15.1 published from `36c1f47` (tag `v0.15.1`).** Both release workflows reran the full CI on the tag and succeeded. Checked afterwards against the public PyPI JSON API, the GitHub release (5 assets) and the ghcr.io registry manifest digest.

- **2026-11-28, 0.15.1 candidate (`main` at `18ecc1e` + the version bump on this branch), local Linux, Python 3.13.18.** R1 clean; R2 2388 passed, 6 skipped, 95.53%; R5 sdist + wheel 0.15.1 from a clean worktree, `twine check --strict` passed; R6 wheel install: `agentsec --version` 0.15.1, `policy validate --strict` OK, `serve --check` OK on both example configs, `probe-isolation` with `AGENTSEC_DLP_FINGERPRINT_KEY` unset: exit 0. R20a and R20b (staging rehearsals) ran on 0.15.0 the same day; 0.15.1 changes no request-path code. CI reruns on the PR and on the tag. Mocks: none beyond the test suite's stubs.

- **2026-11-28, branch `claude/project-thread-jp5e68` (`main` at `8863157` + the `probe-isolation` change), local Linux, Python 3.13.18.** R1 clean; R2 2388 passed, 6 skipped, 95.53%. R20a staging rehearsal as above (0.15.0 and 0.14.1 from PyPI). Mocks: stand-ins listed above. No cloud resources were created.

- **2026-11-28, 0.15.0 published from `5dabd66` (tag `v0.15.0`).** Both release workflows reran the full CI on the tag and succeeded; checked afterwards from the public PyPI JSON API, the GitHub release (5 assets) and the ghcr.io registry manifest digest.

- **2026-11-28, 0.15.0 candidate (`307b85b` on `main` + version bump), local Linux, Python 3.13.18.** R1 clean on `307b85b`; R2 2383 passed, 6 skipped, 95.53%; R5 sdist + wheel 0.15.0 from a clean worktree, `twine check --strict` passed; R6 `agentsec --version` 0.15.0, `policy validate --strict` OK, `serve --check` OK on both example gateway configs (no example uses a plain `localhost` SIEM target); R7 guarded 0/200 and tool_result with `--max-asr 0`; R11 pip-audit clean on four locks. Not rerun locally, evidence from 0.14.1 stands: R9 container (CI `container` job green on PR #178), R10 stub-model gateway run (the 0.15.0 code changes are in offboarding, the CLI, SIEM URL checks and SAML sign-in, none on the chat or MCP request path), R12 (CI `integrations` green), R15 (CI fuzz green). Mocks: built-in simulator only. No cloud resources were created.

- **2026-11-28, 0.14.1 release commit (version bump on top of `320af0b`; PR #176 head), local Linux, Python 3.13.18.** R1 clean; R2 2368 passed, 6 skipped, 95.50%; R5 sdist + wheel 0.14.1 built, `twine check --strict` passed; R6 `agentsec --version` 0.14.1, `policy validate --strict` OK; R7 guarded 0/200 with `--max-asr 0`; R11 lock.py no diff. The bump changes only version strings, CHANGELOG, README and this file, so the R9, R10, R12 and R15 evidence from `379e8e1` stands. CI reruns on the PR head and again on the tag. Mocks: built-in simulator only.
- **2026-11-28, candidate `379e8e1` + README/tracker (final head: see PR #176), local Linux, Python 3.13.18, Docker 29.9.3.** R1 clean; R2 2368 passed, 6 skipped, 95.50%; R4 CI 32/32 on `379e8e1`; R5-R8 from a clean worktree and a non-editable wheel; R9 image built and run hardened; R10 real `agentsec serve` with a stub upstream, three stream modes; R11 pip-audit clean; R12 12 passed; R15 11 targets, 0 crashes. The commit after `379e8e1` changes only README.md and this file; R1, R2 and CI were rerun on it. Mocks: built-in simulators (R7), a local stub upstream (R10), in-process stubs in tests. No live model or paid provider was called. No cloud resources were created.
- **2026-11-28, baseline `ee72330` (`main`), local Linux, Python 3.13.18.** R1 clean; R2 2285 passed, 6 skipped, 95.44% coverage; R5 built and `twine check --strict` passed; R6 wheel install OK; R7 guarded 0/200 and 0/100, naive 500/500; R8 diff empty; R11 pip-audit clean on four locks, lock.py no diff. Mocks: built-in simulators only.

## How a release is published

Pushing a `vX.Y.Z` tag on a commit of `main` starts two workflows. Both first rerun the full CI suite
(`ci.yml` as a reusable workflow) on the tagged commit, and refuse a tag that is not on `main` or does
not match `pyproject.toml`.

- `release.yml`: build, SBOM, provenance attestation, cosign keyless signatures (a
  `<file>.cosign.bundle` for every artifact, verified before publication), GitHub Release, then
  PyPI through trusted publishing (OIDC; no PyPI token is stored anywhere). From 1.0.0 one upload
  step sends four projects: exactly eight files named for the tag's version (the job fails on
  anything else), `agentsec-fuzz`, `agentsec-litellm` and `agentsec-scan` before
  `ai-agent-security-toolkit`, whose `fuzz`, `litellm` and `scan` extras pin them. There is no `skip-existing`: if an upload fails part way, release a new version
  rather than rerunning. Each project needs its own trusted publisher on PyPI naming `release.yml`
  and the `pypi` environment.
- `image.yml`: build, smoke test, Trivy scan, push to ghcr.io with the workflow's own `GITHUB_TOKEN`,
  provenance attestation by image digest, verify. The base image is pinned by digest in `Dockerfile`.

The PyPI upload and the ghcr.io push run in the protected `pypi` environment (the one the PyPI trusted
publisher points at), so each waits for the maintainer's approval in the Actions run: two approvals
per release, one per workflow. Its protection rules (Settings, Environments, `pypi`) must keep the
maintainer as required reviewer, with prevent self-review off for a sole maintainer, and should limit
deployments to `v*.*.*` tags.

Owner actions for the SDK publishes (Settings, Environments; maintainer): the `npm` environment
(`publish-npm.yml`, npm trusted publishing) must have the maintainer as required reviewer and a
deployment rule for `sdk-ts-v*` tags only; `maven-central` (`publish-maven.yml`) the same with
`sdk-java-v*` tags. The workflows' own "tag on `main`" checks run from the workflow file, which a
branch push can edit; the environment rules are the guard a branch cannot change. Optionally, a tag
ruleset limits who can create `v*.*.*`, `sdk-ts-v*` and `sdk-java-v*` tags.

## Residual risks for 0.24.0 (2026-12-16)

- R13: #279 and #281-#283 had two independent Opus reviewers instead of Codex; #284 had no Codex review (CLI/UX only). No review of the combined `v0.23.0..HEAD` diff beyond the release review on the PR.
- Low residuals are listed in their PR bodies (#273, #276, #278-#283) and the review notes: among them reworded tool poisoning (heuristic), `%XX` values split by a window or a line break, holdback buffering some code answers, about 10 s of CPU for 200k of markdown, the LiteLLM deadline still in wall time, git filter/merge drivers with `.git` writable (documented), and casefold collisions in SCIM names (fail safe).
- R10 and R17 ran against `qwen2.5-coder:14b`, not the `llama3.1:8b` of earlier releases (no longer installed here), so their numbers are not comparable with the 0.21.0 page; R10 ran from a local wheel, not the published image.
- B26: orjson advisories, unchanged from 0.22.0.
- R9 not run locally; R20 stays per deployment.

## Residual security risks: maintainer decisions (2026-11-28)

Decided on 2026-11-28 for 0.15.0.

| # | Risk | Decision | Reason |
|---|------|----------|--------------|
| 1 | **OIDC revocation cutoff vs IdP clock skew.** An IdP clock ahead of the gateway by less than `leeway_s` lets a token issued just before a revocation survive it. | **Accepted** | The window is shorter than `leeway_s` (at most 300 s, default 60). Closing it would refuse every fresh sign-in for that long after each revocation. |
| 2 | **Any-case revocation with `user_claim: sub`.** Two OIDC subjects differing only in case would both be cut off. | **Accepted** | Over-revocation fails safe, and IdPs do not issue subjects that differ only in case. |
| 3 | **SAML:** a response without `Destination` is accepted. | **Accepted** | The signed assertion's Recipient and `InResponseTo` bind it to this gateway. |
| 4 | **0.14.0 stores after upgrade:** exact-case disables that 0.14.0 wrote for SCIM-deleted users keep matching exactly. | **Accepted with an upgrade note** | Affects only deployments that ran 0.14.0 with SCIM. CHANGELOG and GATEWAY.md tell operators to run `token offboard` once for those users (it matches any case). |

Verification of the 0.15.0 changes (2026-11-28, branch `claude/project-thread-3g0z22`, Python 3.13, Linux): `ruff check` and `ruff format --check` clean, `mypy src` clean, `pytest` 2383 passed, 6 skipped. Not yet run: a fresh-install run and the R20 staging check, which belong to the 0.15.0 release.

## Backlog (not release blockers)

- Gateway: the per-user token budget (`limits.tokens_per_user_per_day`) is in memory per process; there is no money-denominated budget. (Upstream hostname resolution counts toward the call deadline, and an upstream 429 reaches clients as 429 with a clamped `Retry-After`.)
- Fuzzer: response status line and headers are bounded per read only; the Anthropic SDK timeout is per read; a timed-out synchronous `module:callable` target keeps running in a worker thread. (`header=` takes `env:`/`file:` references, secret files are capped at 64 KiB, and Anthropic refusals score as blocked.)
- Sandbox: the approval timeout (`approval_timeout_s`) is off by default, and a timed-out sync approver keeps running in its thread. (`guard_tool(session=None)` warns, the audit log writes non-finite floats as strings, and `JsonSchemaValidator` caps input at 1,000,000 characters.)
