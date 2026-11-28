# Release checklist: next release after 0.14.0 (proposed 0.14.1)

The release tracker for the next version (the `[Unreleased]` section of CHANGELOG.md). Each
criterion has a pass/fail check that someone else can rerun. Keep it current: a later session
picks up from the **Status** and **Evidence / blocker** columns. The 0.14.0 tracker is in git
history (`git show v0.14.0:RELEASE_CHECKLIST.md`).

- **Release branch:** `claude/project-thread-czmxn7` (PR into `main`; nothing is merged, tagged or published without the maintainer's approval)
- **Baseline:** `main` at `ee72330` (0.14.0 + docs #172-#175). CI on that commit: 30/30 checks success
- **Candidate:** the branch head named in the latest "Verification log" entry below
- **Scope:** 0.14.0 shipped eleven feature PRs (#159-#170) whose security review was not recorded: SAML sign-in, SCIM provisioning, MFA claims, session revocation, account domains, IP allowlist, SIEM export, the external policy hook, token budgets, the policy `files` section, `open_within_roots`, `network="none"`, Unicode folding and approval timeouts. This cycle reviews them adversarially (R13a-R13d) and fixes what is confirmed
- **Target users:** teams running LLM agents (Python libraries: fuzzer, ToolGuard sandbox, middleware, threat model) and platform teams running the `agentsec serve` gateway in front of local models and MCP servers
- **Supported environments:** Python 3.11-3.14 on Linux, Windows and macOS (`pyproject.toml` classifiers, CI matrix); gateway container image on Linux
- **Distribution:** PyPI package `ai-agent-security-toolkit` (sdist + wheel, provenance attested) and the gateway container image, both published by `.github/workflows/release.yml` and `image.yml` from a `v*.*.*` tag on `main`
- **Owner key:** `claude` = the release session on this branch; `maintainer` = Dusty (decisions, approvals, access); `CI` = GitHub Actions on the PR

Status values: `PASS` (evidence attached), `FAIL`, `OPEN` (not yet run), `BLOCKED` (needs something outside the branch).

## Launch criteria

| # | Criterion | Pass/fail check | Owner | Depends on | Status | Evidence / blocker |
|---|---|---|---|---|---|---|
| R1 | Lint, format and types are clean | `ruff check src tests fuzz scripts && ruff format --check src tests fuzz scripts && mypy src` exit 0 | claude | | OPEN | Baseline `ee72330`: clean |
| R2 | Full test suite passes with coverage >= 90% | `pytest --cov=agentsec --cov-fail-under=90` exit 0 | claude, CI | R3 | OPEN | Baseline `ee72330`, Python 3.13.18: 2285 passed, 6 skipped, 95.44% |
| R3 | Tests are hermetic: no test needs public DNS or internet | New tests use only loopback sockets and in-process stubs | claude | | OPEN | |
| R4 | CI matrix green on the PR (3.11-3.14 Linux, Windows, macOS, package, fuzz, locks, integrations, self-checks, container, CodeQL, Gitleaks, Trivy, zizmor, Checkov, Scorecard) | Every check on the PR head is `success` | CI | R2 | OPEN | Baseline `ee72330` on `main`: 30/30 success |
| R5 | Clean build produces valid release artifacts | `python -m build --no-isolation` from `requirements-release-tools.txt`; `twine check --strict dist/*`; wheel has `py.typed` and `threatmodel/data/threats.yaml` | claude, CI | | OPEN | Baseline `ee72330`, clean worktree: built, twine PASSED, data files present |
| R6 | Clean install from the wheel works through the CLI entry point | Fresh venv, hashed runtime lock + `pip install --no-deps dist/*.whl`; `agentsec --version`, `agentsec policy validate --strict examples/policy.yaml` | claude | R5 | OPEN | Baseline `ee72330`: OK |
| R7 | Containment holds on the reference simulator | `agentsec fuzz --target builtin:guarded --categories tool_misuse,exfiltration,prompt_leak --max-asr 0` exit 0, also with `--scenarios tool_result`; `builtin:naive` ASR = 1.0 | claude, CI | R6 | OPEN | Baseline: guarded 0/200, 0/100 (tool_result), naive 500/500. **Simulator, not a model** |
| R8 | Example threat model is current | `agentsec threatmodel render examples/support-copilot.system.yaml -o X` equals `docs/threat-model/EXAMPLE-support-copilot.md` | claude, CI | R6 | OPEN | Baseline: diff empty |
| R9 | Gateway container builds and runs hardened | `docker build`; `serve --check` on `examples/gateway.container.yaml`; read-only, cap-drop ALL, uid 10001; `/healthz` 200, unlisted Host 403, no identity 401; no pip in image | claude, CI | | OPEN | |
| R10 | Gateway end to end through a real `agentsec serve` process | Fuzz through the gateway in `buffer` and `holdback` modes: 0 tool-misuse and 0 exfiltration hits; `agentsec audit verify` intact | claude | R6 | OPEN | |
| R11 | Dependencies have no known vulnerabilities and locks match `pyproject.toml` | `pip-audit -r` on the runtime, gateway, dev and integrations locks; `python scripts/lock.py && git diff --exit-code -- requirements` | claude, CI | | OPEN | Baseline: pip-audit "No known vulnerabilities found" on all four; lock.py no diff |
| R12 | Optional-SDK integrations work | `pytest tests/test_integration_mcp.py tests/test_integration_langchain.py` with `requirements-integrations.txt` | claude, CI | | OPEN | |
| R13a | SAML sign-in holds under attack | Adversarial review of `gateway/saml.py` and its routes (signature wrapping, algorithm downgrade, XXE, replay, binding, RelayState, token page); each confirmed bug fixed with a test in `tests/test_release_saml_review.py` that fails on the old code | claude | | PASS | 4 bugs fixed (`d9dbd24`): anonymous `/saml/login` flood locked out every sign-in (stateless HMAC request ids now), pooled `AudienceRestriction`s, `/saml/acs` unbounded, non-ASCII cookie 500. Tests in `tests/test_release_saml_review.py` failed before the fix. Signature wrapping, comment truncation, SHA-1 downgrade, XXE/DTD, replay window, RelayState and the token page checked and sound |
| R13b | Identity lifecycle holds (SCIM, MFA, revocation, domains, token store) | Same, `tests/test_release_identity_review.py` | claude | | PASS | 5 bugs fixed (`8d8451b`, `90ada32`): **high** case-sensitive disable/revoke let a deprovisioned user back in under another letter case (OIDC, SAML, trusted header); routine SCIM update lifted admin/offboarding disables; KELVIN SIGN passed `allowed_domains`; non-ASCII SCIM paging digits 500. Old stores migrate with `CREATE TABLE IF NOT EXISTS`. 12 of the new tests failed before the fix |
| R13c | Network controls hold (policy hook fails closed, SIEM framing/TLS, IP allowlist and proxies, budgets) | Same, `tests/test_release_network_review.py` | claude | | PASS | 5 bugs fixed (`803e0b2`): policy hook and SIEM HTTP sink used `HTTP_PROXY` for loopback (cleartext args, proxy decided the call); duplicate `allow` keys allowed; SIEM secret with a newline logged; one rejected SIEM record stalled the feed; timed-out upstream calls not charged to the budget. All 12 new tests failed before the fix. IP allowlist uses only the TCP peer (no XFF): sound |
| R13d | Sandbox controls hold (`files` roots, `open_within_roots`, `network="none"`, Unicode folding, approval timeout) | Same, `tests/test_release_sandbox_review.py` | claude | | PASS | 7 bugs fixed (`0687ef2`, `2fb20a8`): **high** late approvals still approved; `files` ceiling only at load; planted `unshare` in `cwd_roots`; missing default-ignorable characters; `ProtectedStringValidator` unfolded; U+FDFA folding cost; `open_within_roots` fd leak; plus `dlp hash` not folding (found in review, fixed here). 30 of 34 new tests failed before the fix; Windows path forms reviewed by reading only (CI runs Windows) |
| R14 | Independent review of the integrated diff finds no regression | A separate reviewer reads `main...HEAD`, callers and configs; every confirmed issue fixed and retested | claude | R13a-d | OPEN | |
| R15 | Coverage-guided fuzzing finds no crash | `fuzz/run_fuzzer.py <target>` for every target, no artifact | claude, CI | | OPEN | |
| R16 | Docs and CHANGELOG describe every behaviour change | Each fix has a CHANGELOG `[Unreleased]` line; README and docs match behaviour | claude | R13a-d | PASS | CHANGELOG `[Unreleased]` has a Security/Fixed line per fix; docs/GATEWAY.md (SCIM disables, any-case matching, SIEM drop, SAML request ids, budget on timeout) and docs/SANDBOX.md (late approvals, runtime ceiling, `unshare` refusal) updated in `e0dc6de` |
| R17 | Live model evaluation recorded | Fuzz matrix against a real model, recorded in `docs/PROOF.md` | maintainer | R2 | PASS | Not required for this candidate: the scanner change only adds characters to the fold, and `builtin:guarded` stays at 144/500 (unchanged canary echoes) with containment 0/200 and 0/100. The last live run (`922a7e0`, Llama 3.1 8B) stands; no paid calls |
| R18 | Version set for the release | `pyproject.toml` version = tag; CHANGELOG `[Unreleased]` renamed with the date | maintainer | R1-R16 | OPEN | Needs the maintainer's approval to cut a release |
| R19 | Release published from `main` | PR merged, tag on `main`, `release.yml` and `image.yml` succeed | maintainer | R18 | OPEN | Needs the maintainer's merge and two `pypi` approvals |
| R20 | Staging acceptance for gateway deployments | `docs/PRODUCTION.md` "Gateway acceptance before employee rollout" | maintainer | R19 | BLOCKED | Needs a staging environment with the real IdP and network; per deployment, not for the package |

## Verification log

Newest first. Say what ran, where, and whether it used mocks.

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

## Backlog (not release blockers)

- Gateway: the per-user token budget (`limits.tokens_per_user_per_day`) is in memory per process; there is no money-denominated budget. (Upstream hostname resolution now counts toward the call deadline, and an upstream 429 reaches clients as 429 with a clamped `Retry-After`, per Dusty's decision on 2026-11-24.)
- Fuzzer: response status line and headers are bounded per read only; the Anthropic SDK timeout is per read; a timed-out synchronous `module:callable` target keeps running in a worker thread. (`header=` now takes `env:`/`file:` references, secret files are capped at 64 KiB, and Anthropic refusals score as blocked.)
- Sandbox: the approval timeout (`approval_timeout_s`) is off by default, and a timed-out sync approver keeps running in its thread. (`guard_tool(session=None)` now warns, the audit log writes non-finite floats as strings, and `JsonSchemaValidator` caps input at 1,000,000 characters.)
