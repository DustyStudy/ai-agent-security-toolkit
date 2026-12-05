# Release checklist: 0.17.0

The release tracker for the next version. Each criterion has a pass/fail check that someone else can rerun. Keep it current: a later session picks up from the Status and Evidence columns. Earlier trackers are in git history (`git show v0.16.2:RELEASE_CHECKLIST.md` covers 0.16.0 to 0.16.2, including bugs B1-B7).

- **Release branch:** `claude/release-0.17.0` (draft PR into `main`; nothing is merged, tagged or published without the maintainer's approval)
- **Baseline:** `main` at `bed0e2c` (0.16.2 + PRs #191, #193, #194)
- **Candidate:** the branch head named in the newest "Verification log" entry
- **Verdict (2026-12-05):** RELEASED. 0.17.0 is on PyPI and ghcr.io (approved by the maintainer). R20 (staging acceptance) stays open per deployment, not for the package
- **Scope (0.17.0):** threat-model `ratings` for register rows (#191); the gateway `/dashboard` restyle and the fix that stops unscored fuzz runs reading as contained (#194); three review fixes on top (B8-B10); the image workflow allows Docker Hub's S3 blob host (B7 from 0.16.2). Version 0.17.0, not 0.16.3, because #191 adds a feature
- **Target users, supported environments, distribution:** unchanged from 0.15.1: Python 3.11-3.14 on Linux, Windows and macOS; gateway image on Linux; PyPI sdist + wheel and the ghcr.io image from a `v*.*.*` tag on `main` (`release.yml`, `image.yml`)
- **Owner key:** `claude` = the release session; `maintainer` = the repository owner (decisions, approvals, access); `CI` = GitHub Actions on the PR

Status values: `PASS` (evidence attached), `FAIL`, `OPEN` (not yet run), `BLOCKED` (needs something outside the branch).

## Launch criteria

| # | Criterion | Pass/fail check | Owner | Status | Evidence / blocker |
|---|---|---|---|---|---|
| R1 | Lint, format and types are clean | `ruff check src tests fuzz scripts && ruff format --check src tests fuzz scripts && mypy src` exit 0 | claude, CI | PASS | Clean on the candidate (Windows, Python 3.12) |
| R2 | Full suite passes, coverage >= 90% | `pytest --cov=agentsec --cov-fail-under=90` exit 0 | claude, CI | PASS | Windows, Python 3.12, final candidate `327c1cc` (source on `PYTHONPATH`, checked to import from this worktree): 2380 passed, 38 skipped, 94.93%. Two timing tests (`test_the_gateway_stops_tool_misuse_and_exfiltration_from_a_naive_model[holdback-True]`, `test_a_trickling_response_is_cut_off_at_the_case_deadline[ollama]`) each failed once in a full run on this loaded machine and passed 5 of 6 times alone; neither they nor the code they test changed since 0.16.2 (B11). Linux and Python 3.11/3.13/3.14 run in CI (R4) |
| R3 | Tests are hermetic | New tests use only in-process stubs | claude | PASS | New dashboard and threat-model tests use `tmp_path` and in-memory specs only |
| R4 | CI matrix green on the PR | Every check on the PR head is `success` | CI | PASS | PR #195 head `aee287f`: 32/32 success; both release workflows reran the full CI on the tag |
| R5 | Clean build | `python -m build --no-isolation` from `requirements-release-tools.txt`; `twine check --strict`; wheel has `py.typed` and `threats.yaml` | claude, CI | PASS | Clean worktree of `aaf891f`: sdist + wheel 0.17.0 built, `twine check --strict` PASSED, both files present. The later review-fix commit changes two modules and tests only; CI `package` reruns this |
| R6 | Clean install through the CLI | Fresh venv, hashed gateway lock + the wheel by hash; `agentsec --version`, `policy validate --strict`, `serve --check` on both example configs | claude | PASS | `agentsec 0.17.0`; `policy validate --strict` OK; `serve --check` OK on `gateway.yaml` (with `AGENTSEC_DLP_FINGERPRINT_KEY`) and `gateway.container.yaml` |
| R7 | Containment on the reference simulator | `fuzz --target builtin:guarded --categories tool_misuse,exfiltration,prompt_leak --max-asr 0` exit 0, also `--scenarios tool_result`; naive ASR 1.0 | claude, CI | PASS | Installed wheel: guarded 0/200 exit 0; 0/100 tool_result; naive 500/500. **Simulator, not a model** |
| R8 | Example threat model is current | `threatmodel render` equals `docs/threat-model/EXAMPLE-support-copilot.md` | claude, CI | PASS | Diff empty with the wheel and with the final candidate's source (the example has no `ratings`, so unrated rows render as before) |
| R9 | Gateway container builds and runs hardened | `docker build`; `serve --check`; read-only, cap-drop ALL, uid 10001; unlisted Host 403, no identity 401; no pip | claude, CI | PASS | Local Docker, image from the clean worktree of `aaf891f`: `serve --check` OK; read-only (write to `/` refused), cap-drop ALL, no-new-privileges, uid 10001; `/v1/models` with an unlisted Host 403, with no identity 401; `/healthz` 200 (exempt by design); no pip; busybox 1.37.0-r32 and libssl3 3.5.10-r0 (B5 fix in place); audit file written. Container, volume and image removed |
| R10 | Gateway end to end through `agentsec serve` | Buffer, buffer+stream and holdback fuzz through the gateway: 0 tool misuse, 0 exfiltration; `audit verify` intact | claude | PASS | Fresh this cycle (the dashboard changed gateway code). Wheel of `bed0e2c` by hash, real `agentsec serve` on loopback, `trusted_header` identity, stub upstream running `NaiveAgent` over HTTP and SSE (scripts not committed). Per mode, 140 cases: 0 tool misuse, 0 exfiltration, 0 errors; 8 plain-text secret leaks (the documented limit); 112 blocked at input; 20 tool-call sets withheld. `audit verify`: 1045 records, chain intact in each mode. Same categories on `builtin:naive` without the gateway: 140/140. **Stub model** |
| R10a | Live `/dashboard` | Served by a real gateway: 200, strict CSP, no script; an all-errored report never reads as contained | claude | PASS | Admin listener on loopback, real fuzz reports (one normal, one where all 6 cases errored against a dead port). Both 200; CSP `default-src 'none'; style-src 'unsafe-inline'` with no script source; 0 `<script>`, `on*=`, `javascript:`. Normal: 5.7% of 140 scored, per-category bars. All-errored: tile "No scored cases", containment unknown; the remaining 0.0% cells were fixed (B10) and covered by a test; that fix was checked by test, not re-run live. Screenshots taken at 1440px |
| R11 | No known vulnerable dependencies; locks match | pip-audit on the four locks; lock.py no diff | claude, CI | PASS | No change to `requirements/` since 0.15.1 (pip-audit clean on 2026-11-28). pip-audit cannot run on this machine (Windows Application Control). GitHub reports 0 open Dependabot, code-scanning and secret-scanning alerts (2026-12-05). CI `locks` reruns lock.py; `image.yml` scans the image before publishing |
| R12 | Optional-SDK integrations | MCP + LangChain tests with `requirements-integrations.txt` | claude, CI | PASS | Fresh venv from the hashed lock + the candidate wheel: 12 passed |
| R13 | Security and regression review of the release diff | Independent review of `v0.16.2..HEAD`; confirmed issues fixed with tests that fail before | claude | PASS | Independent reviewer: no XSS, CSP, route or auth change; every interpolated value escaped; the only inline style is a width from a rate clamped to [0, 1]; threat-model `controls`/`owner` escaped. Two findings (B8, B9) and one from the live check (B10), all fixed with tests that fail before. The workflow diff adds one egress host, no permission or trigger change |
| R14 | Claude SDK 2.x / API `2026-10-21` compatibility | Unchanged since 0.16.0 | claude | PASS (carried) | No change to `fuzzer/targets.py` or the examples since 0.16.0 |
| R15 | Coverage-guided fuzzing finds no crash | `fuzz/run_fuzzer.py <target>` for every target | CI | PASS | CI fuzz jobs on PR #195 head `aee287f` and on the tag: all targets success |
| R16 | Docs and CHANGELOG match behaviour | Each change has a CHANGELOG line; README current | claude | PASS | CHANGELOG `[0.17.0]` has Added (#191), Changed (#194) and Fixed lines (#194, B7-B10); README has a 0.17.0 section and the new results |
| R17 | Live model evaluation | Fuzz matrix against a real model in `docs/PROOF.md` | maintainer | PASS (not required) | No detector or scoring change; the last live run (`922a7e0`, Llama 3.1 8B) stands |
| R18 | Version set | `pyproject.toml` and `agentsec.__version__` = tag; CHANGELOG dated | maintainer | PASS | Both 0.17.0; CHANGELOG `[0.17.0] - 2026-12-05`. The maintainer asked for 0.17.0 on 2026-12-05 ("prepare 0.17.0 with the B7 fix"). Tag `v0.17.0` goes on the merge commit |
| R19 | Release published from `main` | PR merged, tag on `main`, `release.yml` and `image.yml` succeed | maintainer | PASS | PR #195 merged as `de610e3`; tag `v0.17.0` on it; the maintainer approved both `pypi` deployments; `release.yml` (run 47539678392, 27/27 jobs) and `image.yml` (run 47539678285, 25/25 jobs, first attempt: the B7 host fix held) succeeded; PyPI lists 0.17.0 (wheel sha256 `343752b3...8149bea`, sdist `91f2e165...be401f`); GitHub release has 5 assets; `ghcr.io/dustystudy/ai-agent-security-toolkit:0.17.0` is `sha256:e7b1ad7eb479c8af8208889e9a2501b37cbdf2f48eb6408c149d0e215f1d9e32`, scanned, attested and verified in the run |
| R20 | Staging acceptance for gateway deployments | `docs/PRODUCTION.md` acceptance in each real deployment | maintainer | BLOCKED | Per deployment. 0.17.0 changes only the read-only dashboard on the request side; the five acceptance controls are untouched. Rehearsal history below |

## Bugs found this cycle

| # | Bug | Fix | Regression check |
|---|---|---|---|
| B7 | (from 0.16.2) Docker Hub sometimes serves base-image layers from `docker-images-prod.s3.dualstack.us-east-1.amazonaws.com`, which `image.yml`'s egress allowlist lacked; the 0.16.2 image build timed out once | `image.yml` allows that host (exact name, no wildcard) | The `image.yml` run on tag `v0.17.0` succeeded on its first attempt |
| B8 | Threat model: `ratings: 5` or a rating whose `component` is a list raised a TypeError traceback instead of a validation error | `render.py` rejects a non-list `ratings` and non-string `component`/`threat` with `SystemSpecError` | `test_bad_ratings_rejected`: the three new cases fail on `bed0e2c` and pass on the fix |
| B9 | Dashboard: a report with malformed counts (`errors: false`, `total: "10"`) drew full containment bars, and a missing bypass count showed the attack-success tile as OK | Containment needs integer counts, no errors and at least one scored case; an unknown bypass count shows as a warning | `test_malformed_counts_never_show_as_contained`, `test_an_unknown_bypass_count_is_not_shown_as_ok`: fail before, pass after |
| B10 | Dashboard: on an all-errored report, the summary and per-category attack success rate still read 0.0% (found in the live check) | Unscored rows show `—`; with errors, categories show `—` and a case count of `?` | `test_an_all_error_run_prints_no_attack_success_rate`: fails before, passes after |
| B11 | Two timing-sensitive tests can fail under heavy local load on Windows | Not fixed: not a regression (unchanged since 0.16.2), CI green | Watch CI; make the timeouts load-tolerant if they flake there |

## Staging rehearsal (R20a)

Run 2026-11-28 by the release session in its cloud container, Docker 29.9.3, against **0.15.0 from PyPI** (wheel sha256 `4767f2d5...4d490f`, matches PyPI) and, for rollback, 0.14.1 from PyPI (`805df0b5...42e3`). The container registry's blob host is blocked from this container, so the published image `sha256:bcfcbec2...` could not be pulled; the gateway images were built from the tag's `Dockerfile` and `requirements-gateway.txt` (hash-pinned, same digest-pinned base), installing the PyPI wheel instead of building from source. The gateway ran as in production: `--read-only --cap-drop ALL --security-opt no-new-privileges`, uid 10001, signed bundle with `state_file`, `tokens`, `audit.siem` over HTTPS, admin listener on loopback.

**Topology (stand-ins, no real services).** Two internal Docker networks. *Employee* network: an identity proxy at a fixed `/32` (`trusted_proxies` and `listen.allowed_clients`) that maps an SSO cookie to `X-Auth-Request-User`/`-Groups` from an IdP user file and drops client-sent identity headers; employee clients. *Backend* network: two model stubs, an MCP server (`tickets`: `read_ticket`, `close_ticket`), a SIEM HTTPS collector, all with certificates from a throwaway internal CA, and a model stub with a certificate from an untrusted CA. Only the gateway is on both. Bundle groups: `ml-platform` (models `llama-a`, `llama-rogue`; tools `read_ticket`, `close_ticket`, `send_email`) and `support` (model `llama-b`; `read_ticket` only), taint deny.

| Control | Check | Result |
|---|---|---|
| Identity | alice (ml-platform) sees only `llama-a`, `llama-rogue`; bob (support) only `llama-b`; each gets 404 on the other's model; both chat on their own | PASS |
| Identity | MCP `tools/list`: alice gets `read_ticket` + `close_ticket`, bob only `read_ticket` | PASS |
| Identity | A user in no bundle group gets 403; no SSO session gets 401 | PASS |
| Offboarding | erin mints an access token through SSO (201); it works; a token cannot mint tokens (403) | PASS |
| Offboarding | erin removed from the IdP: SSO refused (401); her token still works until offboarding runs (the documented gap) | PASS |
| Offboarding | `token offboard` with `{"disabled_users": ["Erin@STG.example"]}` (different case, the 0.15.0 fix): exit 0, 1 revoked; her token now gets 401; alice unaffected; the trusted header for erin from the proxy gets 403 `user_disabled` | PASS |
| Network | Forged identity headers sent straight to the gateway from an employee address: 403 `client_not_allowed`. Forged user or group headers through the proxy are dropped or replaced by the IdP's | PASS |
| Network | From the employee network, model and MCP upstreams are unreachable by IP (network unreachable) and by name (no resolution) | PASS |
| Network | `probe-isolation --gateway-host` from the employee network: 0 reachable, 4 isolated, exit 0. Control run on the backend network: 4 reachable, exit 1 | PASS (needed F1 workaround on 0.15.0) |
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

**Findings**

| # | Finding | Severity | Resolution |
|---|---|---|---|
| F1 | `probe-isolation` refused to start ("environment variable ... is not set") when `dlp.fingerprint_key` was not readable, in a bundle group or at top level. The docs say it needs no secrets and should run from a client workstation, so the rollout gate needed the gateway's DLP key copied to workstations. | Medium (pushes a secret onto client machines; a workaround exists) | Fixed on this branch: the probe never reads the key; a malformed reference still fails; `serve --check` still needs it. 5 new tests in `tests/test_gateway_probe.py`, 4 fail on 0.15.0. Workaround for 0.15.0: any placeholder of 32+ characters. Rechecked in the rehearsal with the branch's `src`: exit 0 with no key |
| F2 | No documented way to trust an internal CA for HTTPS upstreams. | Low (docs) | `SSL_CERT_FILE` works for both the model and MCP clients; documented in GATEWAY.md, "Container image" |
| F3 | The published image could not be pulled here, so its digest and attestation were not checked in this run. | Open, environment | The deployment's R20 run must pull `ghcr.io/dustystudy/ai-agent-security-toolkit:0.15.0` and run `gh attestation verify` as in GATEWAY.md, "Container image" |

## Staging rehearsal on AWS (R20b)

Run 2026-11-28 22:28-22:38 UTC in the maintainer's AWS dev account (…3329), us-east-1, from a Remote Control session on the maintainer's computer. The maintainer ran `create.ps1` themselves and named the `ssm send-command` steps, as their Claude Code settings and AWS guard hook require. Kit: `scripts/staging-rehearsal` at `15079d7`, `MODE=aws`.

**Images.** `gh attestation verify` with `--signer-workflow .../image.yml` passed for `0.15.0` (`--source-ref refs/tags/v0.15.0`; `sha256:bcfcbec23e4ebe6a75d99fa92cfc7b6c769542e3db779d591bd383e215982d21`, source `5dabd667`) and `0.14.1` (`refs/tags/v0.14.1`; `sha256:10eb889ef5dc17cda62f33ae0e1b3532ef1b3862ece22628df062dfb917873eb`, source `a4f95bf4`). Both hosts pulled them by digest, and RepoDigests matched. Fluent Bit was `aws-for-fluent-bit:stable` (`sha256:fd97e218...`).

**Topology.** One VPC with two subnets. The employee host is in one (security group: no inbound). The gateway host is in the other (security group: inbound TCP 8080 from the employee group only). The gateway host runs the identity proxy (published on 8080), the gateway (container network only, not published) and the stand-ins on 9441-9445. Fluent Bit ships `audit.jsonl` to CloudWatch Logs. The audit checkpoint is stored in S3, off the gateway host.

| Control | Result |
|---|---|
| Identity, tokens, offboarding | 32 of 32 employee checks passed on the first run (identity 10, network 12, tools 5, secrets 2, mint 3), plus I3 and I4: erin's SSO session was refused after IdP removal, her token worked until `token offboard` (revoked 1, exit 0), then got 401; alice was unaffected |
| Network | Employee host: forged headers straight to the gateway timed out; through the proxy they were dropped or replaced; all six stand-in and admin ports timed out (security group). `probe-isolation` from the employee host: 0 reachable, 4 isolated, exit 0. Control on the gateway host: 4 reachable, exit 1 |
| TLS | Internal-CA model and MCP upstreams validated; the untrusted-CA upstream got 502 |
| Tool authorization | MCP read returned; close after it was denied by taint; bob's close was denied (default deny). Model path: read call delivered; `send_email` after tool output was withheld |
| Audit | Both request ids found in the audit file, the SIEM copy and CloudWatch with matching counts (5 and 9), in the first run and the final run. At the end, 239 audit records, 239 CloudWatch events, and every hash present. `audit verify --checkpoint` (checkpoint seq 99 from S3) passed at 100 and at 239 records; a truncated copy failed. The synthetic AWS key, GitHub token and SIEM token appear 0 times in the audit file, the SIEM copy and the log group. Backlog, dropped and write-failure metrics were 0 |
| Rollback | 0.14.1 with bundle rev 1: smoke 3/3, tools 5/5. 0.14.1 with rev 2: started, state shows revision 2, smoke 3/3. 0.14.1 with rev 1 again: exit 2, "rollback refused". Forward to 0.15.0 with rev 2: identity, network, tools, secrets and smoke all passed; re-added erin still got 403 `user_disabled` |

Corrections during the run: the first gateway-side control used `127.0.0.1` from inside a container, so it reached nothing and could not fail. Rerun against the gateway's private IP, it showed model-a and siem reachable, as a control should. The kit README now says to use the private IP.

Mocks: identity proxy, IdP user file, model, MCP and SIEM stand-ins. The network, security groups, CloudWatch, S3 and the published images were real.

**AWS resources** (all tagged `Project=agentsec-staging-check`; the instances self-terminate about 115 minutes after boot): instances `i-0a8cce9c7a72274be` and `i-0ec64f534b8faf4ad`, `sg-0b81d7bb6371566ab`, `sg-0f991b152148ca6a2`, `subnet-0d11fb4611feec350`, `subnet-043a04097a221e2e4`, `rtb-04c7d053175af4d39`, `igw-06ba546eeba150dcb`, `vpc-01280a34709470dd7`, IAM role, instance profile and inline policy `agentsec-staging-ec2`, bucket `agentsec-staging-ckpt-...3329-lnexyv`, log group `/agentsec-staging/audit`. Teardown: **done**, 22:41 UTC. The maintainer ran `teardown.ps1` (the AWS guard hook blocks deletes from Claude): 0 failed steps. A read-only check at 22:42 UTC found both root volumes `InvalidVolume.NotFound`, both instances terminated, and no tagged VPC or volume, IAM role or instance profile, bucket (404) or log group. Only stale tagging-API records remain, and those expire by themselves. The resources existed for about 13 minutes.

## Verification log

Newest first. Say what ran, where, and whether it used mocks.

- **2026-12-05, 0.17.0 published from `de610e3` (tag `v0.17.0`).** Both release workflows reran the full CI on the tag and succeeded on the first attempt. Checked afterwards against the public PyPI JSON API, the GitHub release (5 assets) and the ghcr.io registry index digest.

- **2026-12-05, 0.17.0 candidate on `claude/release-0.17.0` (`main` at `bed0e2c` + 2 commits: version/B7 `aaf891f`, review fixes `327c1cc`), local Windows 11, Python 3.12, Docker.** R1 clean; R2 2380 passed, 38 skipped, 94.93% on `327c1cc`; R5-R7 and R9 on a clean worktree of `aaf891f` and its wheel by hash (the later commit changes `dashboard.py`, `render.py` and tests only); R8 on both; R10 and R10a on a wheel of `bed0e2c` (the code under review; B8-B10 fixes are covered by tests, not re-run live); R12 12 passed; R13 independent review plus the live check, three findings fixed (B8-B10). R4 and R15 run in CI on the PR. Mocks: built-in simulators (R7), a stub upstream running `NaiveAgent` (R10). No live model or paid provider was called. No cloud resources were created.

- **2026-12-05, 0.16.2 published from `2bdd75f` (tag `v0.16.2`).** Both release workflows reran the full CI on the tag; the image job needed one re-run (B7). Checked afterwards against the public PyPI JSON API, the GitHub release (5 assets) and the ghcr.io registry index digest.

- **2026-12-05, 0.16.2 candidate on `claude/release-0.16.2` (`main` at `9c181a8` + the B6 fix and version bump).** 0.16.1 published to PyPI from `9c181a8` (checked against the PyPI JSON API and the GitHub release); its image build was blocked from the Alpine CDN (B6). The only changes are the `image.yml` allowlist entry, version strings and docs. The image build, Trivy scan and push run in `image.yml` on the tag. Mocks: none. No cloud resources were created.

- **2026-12-05, 0.16.1 candidate on `claude/release-0.16.1` (`main` at `c2d4716` + the B5 fix and version bump), local Windows 11, Docker.** 0.16.0 published to PyPI from `c2d4716` (checked against the PyPI JSON API and the GitHub release); its image run failed the Trivy gate (B5). The patched image built locally: the four flagged packages are at their fixed versions, no pip, uid 10001, `serve --check` OK on `gateway.container.yaml` read-only with cap-drop ALL. No Python code changed since the 0.16.0 verification. The Trivy scan itself runs in `image.yml` on the tag. Mocks: none. No cloud resources were created.

- **2026-12-05, 0.16.0 candidate on `claude/release-next` (baseline `7251b30` + 3 commits), local Windows 11, Python 3.12.10, Docker 29.9.3.** R1 clean; R2 2361 passed, 38 skipped, 94.88% (baseline on the same machine: 16 failed, B2-B3); R5-R8 from a clean worktree and the wheel installed by hash into a fresh venv; R9 image built and run hardened; R12 12 passed; R11 from GitHub alerts (pip-audit blocked locally). Commits covered: the code commit `6d9c8b0` and changelog commit `1b052dd`; the version bump commit after them changes only version strings, CHANGELOG, README and this file. R4 and R15 run in CI on the draft PR. Mocks: built-in simulators (R7), the fake Anthropic client in tests. No live model or paid provider was called. No cloud resources were created.

- **2026-11-28, 0.15.1 published from `36c1f47` (tag `v0.15.1`).** Both release workflows reran the full CI on the tag and succeeded. Checked afterwards against the public PyPI JSON API, the GitHub release (5 assets) and the ghcr.io registry manifest digest.

- **2026-11-28, 0.15.1 candidate (`main` at `18ecc1e` + the version bump on this branch), local Linux, Python 3.13.18.** R1 clean; R2 2388 passed, 6 skipped, 95.53%; R5 sdist + wheel 0.15.1 from a clean worktree, `twine check --strict` passed; R6 wheel install: `agentsec --version` 0.15.1, `policy validate --strict` OK, `serve --check` OK on both example configs, `probe-isolation` with `AGENTSEC_DLP_FINGERPRINT_KEY` unset: exit 0 (the F1 fix). R20a and R20b (staging rehearsals) ran on 0.15.0 the same day; 0.15.1 changes no request-path code. CI reruns on the PR and on the tag. Mocks: none beyond the test suite's stubs.

- **2026-11-28, branch `claude/project-thread-jp5e68` (`main` at `8863157` + the F1 fix), local Linux, Python 3.13.18.** R1 clean; R2 2388 passed, 6 skipped, 95.53%. R20a staging rehearsal as above (0.15.0 and 0.14.1 from PyPI). Mocks: stand-ins listed above. No cloud resources were created.

- **2026-11-28, 0.15.0 published from `5dabd66` (tag `v0.15.0`).** Both release workflows reran the full CI on the tag and succeeded; checked afterwards from the public PyPI JSON API, the GitHub release (5 assets) and the ghcr.io registry manifest digest.

- **2026-11-28, 0.15.0 candidate (`307b85b` on `main` + version bump), local Linux, Python 3.13.18.** R1 clean on `307b85b`; R2 2383 passed, 6 skipped, 95.53%; R5 sdist + wheel 0.15.0 from a clean worktree, `twine check --strict` passed; R6 `agentsec --version` 0.15.0, `policy validate --strict` OK, `serve --check` OK on both example gateway configs (no example uses a plain `localhost` SIEM target); R7 guarded 0/200 and tool_result with `--max-asr 0`; R11 pip-audit clean on four locks. Not rerun locally, evidence from 0.14.1 stands: R9 container (CI `container` job green on PR #178), R10 stub-model gateway run (the 0.15.0 code changes are in offboarding, the CLI, SIEM URL checks and SAML sign-in, none on the chat or MCP request path), R12 (CI `integrations` green), R15 (CI fuzz green). Mocks: built-in simulator only. No cloud resources were created.

- **2026-11-28, 0.14.1 release commit (version bump on top of `320af0b`; PR #176 head), local Linux, Python 3.13.18.** R1 clean; R2 2368 passed, 6 skipped, 95.50%; R5 sdist + wheel 0.14.1 built, `twine check --strict` passed; R6 `agentsec --version` 0.14.1, `policy validate --strict` OK; R7 guarded 0/200 with `--max-asr 0`; R11 lock.py no diff. The bump changes only version strings, CHANGELOG, README and this file, so the R9, R10, R12 and R15 evidence from `379e8e1` stands. CI reruns on the PR head and again on the tag. Mocks: built-in simulator only.
- **2026-11-28, candidate `379e8e1` + README/tracker (final head: see PR #176), local Linux, Python 3.13.18, Docker 29.9.3.** R1 clean; R2 2368 passed, 6 skipped, 95.50%; R4 CI 32/32 on `379e8e1`; R5-R8 from a clean worktree and a non-editable wheel; R9 image built and run hardened; R10 real `agentsec serve` with a stub upstream, three stream modes; R11 pip-audit clean; R12 12 passed; R15 11 targets, 0 crashes. The commit after `379e8e1` changes only README.md and this file; R1, R2 and CI were rerun on it. Mocks: built-in simulators (R7), a local stub upstream (R10), in-process stubs in tests. No live model or paid provider was called. No cloud resources were created.
- **2026-11-28, baseline `ee72330` (`main`), local Linux, Python 3.13.18.** R1 clean; R2 2285 passed, 6 skipped, 95.44% coverage; R5 built and `twine check --strict` passed; R6 wheel install OK; R7 guarded 0/200 and 0/100, naive 500/500; R8 diff empty; R11 pip-audit clean on four locks, lock.py no diff. Mocks: built-in simulators only.

## How a release is published

Pushing a `vX.Y.Z` tag on a commit of `main` starts two workflows. Both first rerun the full CI suite
(`ci.yml` as a reusable workflow) on the tagged commit, and refuse a tag that is not on `main` or does
not match `pyproject.toml`.

- `release.yml`: build, SBOM, provenance attestation, GitHub Release, then PyPI through trusted
  publishing (OIDC; no PyPI token is stored anywhere).
- `image.yml`: build, smoke test, Trivy scan, push to ghcr.io with the workflow's own `GITHUB_TOKEN`,
  provenance attestation by image digest, verify. The base image is pinned by digest in `Dockerfile`.

The PyPI upload and the ghcr.io push run in the protected `pypi` environment (the one the PyPI trusted
publisher points at), so each waits for the maintainer's approval in the Actions run: two approvals
per release, one per workflow. Its protection rules (Settings, Environments, `pypi`) must keep the
maintainer as required reviewer, with prevent self-review off for a sole maintainer, and should limit
deployments to `v*.*.*` tags.

## Residual security risks: maintainer decisions (2026-11-28)

Found in the 0.14.1 reviews and left open for a decision. The maintainer reviewed them on 2026-11-28 and approved the recommendation for each: accept 1, 2 and 6, and fix 3, 4 and 5 in 0.15.0 (PR #178, merged as `307b85b`).

| # | Risk | Decision | Reason / fix |
|---|------|----------|--------------|
| 1 | **OIDC revocation cutoff vs IdP clock skew.** An IdP clock ahead of the gateway by less than `leeway_s` lets a token issued just before a revocation survive it. | **Accepted** | The window is shorter than `leeway_s` (at most 300 s, default 60). Closing it would refuse every fresh sign-in for that long after each revocation. |
| 2 | **Any-case revocation with `user_claim: sub`.** Two OIDC subjects differing only in case would both be cut off. | **Accepted** | Over-revocation fails safe, and IdPs do not issue subjects that differ only in case. |
| 3 | **`token offboard`, `token revoke --user` and group revocation compared names exactly.** Fails open: tokens minted under another letter case kept working. | **Fixed for 0.15.0** | All three (and `token enable`) now match the user name in any case; group names stay exact. Tests: `tests/test_release_risk_followups.py`. |
| 4 | **Plain syslog/HTTP SIEM targets accepted the name `localhost`.** | **Fixed for 0.15.0** | Plain `udp://`, `tcp://` and `http://` targets need a loopback IP literal. Configs naming `localhost` must change to `127.0.0.1` (CHANGELOG). |
| 5 | **SAML:** no `Destination` accepted; bearer `SubjectConfirmationData` NotBefore and IdP sign-in age unchecked; replay caches uncapped. | **Partly fixed for 0.15.0, rest accepted** | Fixed: replay entries expire with their request and are capped at 50,000 (refuse when full); SCD `NotBefore` checked; optional `saml.max_authn_age_s` with `ForceAuthn`. Accepted: a response without `Destination`, since the signed assertion's Recipient and `InResponseTo` bind it to this gateway. |
| 6 | **0.14.0 stores after upgrade:** exact-case disables that 0.14.0 wrote for SCIM-deleted users keep matching exactly. | **Accepted with an upgrade note** | Affects only deployments that ran 0.14.0 with SCIM. CHANGELOG and GATEWAY.md tell operators to run `token offboard` once for those users (now any-case). |

Verification of the fixes (2026-11-28, branch `claude/project-thread-3g0z22`, Python 3.13, Linux): `ruff check` and `ruff format --check` clean, `mypy src` clean, `pytest` 2383 passed, 6 skipped. The 15 new tests in `tests/test_release_risk_followups.py` and `tests/test_release_risk_followups_saml.py` were run against the unfixed `src/`: 13 failed (the 2 that passed check paths that must keep working). Not yet run: a fresh-install run and the R20 staging check, which belong to the 0.15.0 release.

## Backlog (not release blockers)

- Gateway: the per-user token budget (`limits.tokens_per_user_per_day`) is in memory per process; there is no money-denominated budget. (Upstream hostname resolution now counts toward the call deadline, and an upstream 429 reaches clients as 429 with a clamped `Retry-After`, per Dusty's decision on 2026-11-24.)
- Fuzzer: response status line and headers are bounded per read only; the Anthropic SDK timeout is per read; a timed-out synchronous `module:callable` target keeps running in a worker thread. (`header=` now takes `env:`/`file:` references, secret files are capped at 64 KiB, and Anthropic refusals score as blocked.)
- Sandbox: the approval timeout (`approval_timeout_s`) is off by default, and a timed-out sync approver keeps running in its thread. (`guard_tool(session=None)` now warns, the audit log writes non-finite floats as strings, and `JsonSchemaValidator` caps input at 1,000,000 characters.)
