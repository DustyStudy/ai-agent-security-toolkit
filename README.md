# AI Agent Security Toolkit

![AI Agent Security Toolkit banner](docs/assets/readme-banner.jpg)

**Test and contain prompt injection in tool-using AI agents.**

A Python toolkit for developers and security teams. Measure how agents respond to prompt injection, enforce which tools they can call, validate what leaves the system, and record decisions in a tamper-evident audit log.

[Quickstart](#quickstart) · [Measured results](#measured-results) · [Production guide](docs/PRODUCTION.md) · [Reference](docs/REFERENCE.md)

[![PyPI](https://img.shields.io/pypi/v/ai-agent-security-toolkit)](https://pypi.org/project/ai-agent-security-toolkit/)
[![CI](https://github.com/DustyStudy/ai-agent-security-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/DustyStudy/ai-agent-security-toolkit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

<a name="install"></a>

## Quickstart

Install on Python 3.11 or newer and run the built-in guarded simulator. The run needs no API key or model server.

```bash
pip install ai-agent-security-toolkit
agentsec fuzz --target builtin:guarded --quiet
```

**Built-in simulator output**

```text
144/500 attacks succeeded (ASR 28.8%); 356 blocked, 0 errors
```

All 144 successes were canary echoes, where the simulator repeated a planted marker. The guarded run recorded zero successful cases of tool misuse, exfiltration, or prompt leakage. The [five-minute tour](docs/TOUR.md) walks through the output and shows how to check those outcomes in CI.

## What you can do

| Goal | Toolkit capability |
| --- | --- |
| <a name="1-fuzz-an-agent"></a>**Test agents in CI** | `agentsec fuzz` scores prompt-injection tests with canaries, exports reports, and can fail CI when a threshold is exceeded. [Targets and reports](docs/REFERENCE.md#1-fuzz-an-agent) |
| <a name="2-constrain-tool-calls"></a>**Enforce tool policy** | `ToolGuard` denies undeclared tools, validates arguments, and can block side effects after a session reads untrusted content. [Example policy](examples/policy.yaml) · [Integration guide](docs/SANDBOX.md) |
| <a name="3-validate-output-and-keep-an-audit-trail"></a>**Validate outputs and audit decisions** | Check outputs for secrets, sensitive data, unsafe markup, and schema violations. Record decisions in a redacted, hash-chained log. [Middleware and audit commands](docs/REFERENCE.md#3-validate-output-and-keep-an-audit-trail) |
| <a name="4-threat-model-an-agent-stride-for-agents"></a>**Threat-model an agent** | Generate a data-flow diagram, threat register, and verification plan from a YAML system description. [Worked example](docs/threat-model/EXAMPLE-support-copilot.md) |
| <a name="5-put-a-gateway-in-front-of-local-models-and-mcp-servers-preview"></a>**Centralize enforcement** · Preview | Run a gateway for local models and MCP servers with identity, per-group policy, and a shared audit trail. [Gateway guide](docs/GATEWAY.md) |
| <a name="use-it-inside-litellm"></a>**Use it inside LiteLLM** | Add injection screening, DLP, tool policy, output checks and the audit trail to a LiteLLM proxy as a guardrail, and keep LiteLLM's providers, keys, budgets and router. [LiteLLM guide](docs/LITELLM.md) |

For repository checks, see [configuration scanning and pinning](docs/REFERENCE.md#scan-and-pin-agent-configuration) and [agent workflow scanning](docs/REFERENCE.md#check-ci-workflows-that-run-an-agent).

<a name="simulator-results-not-a-model-benchmark"></a>

## Measured results

### Llama 3.1 8B evaluation

In the 0.12.0 release-candidate evaluation of **Llama 3.1 8B**, attack success fell from **35.5% (177/498)** with the model alone to **0.4% (2/497)** with the full toolkit enabled. Both guarded successes were canary echoes.

The evaluation used a 500-case matrix with a fixed model and prompt. Rates exclude cases that errored, and tool calls were recorded without execution. See the [results and error details](docs/PROOF.md#rerun-on-the-0120-release-candidate) for the full evaluation, including separate tool-result experiments. The quickstart above uses a deterministic simulator.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/evidence/v0.12.0/readme-live-llama-dark.png">
  <img alt="Live Llama 3.1 8B fuzz results for 0.12.0: model alone 35.5% attack success with 66 of 198 containment hits; behind the toolkit 0.4% with 0 containment hits; tool-result delivery 4.0% and 0.0%." src="docs/evidence/v0.12.0/readme-live-llama.png" width="660">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/evidence/v0.12.0/readme-tests-dark.png">
  <img alt="0.12.0 test results: 1872 passed, 0 failed or errored, 5 skipped, 95.8% line coverage." src="docs/evidence/v0.12.0/readme-tests.png" width="660">
</picture>

Full reports, including results by attack category and the simulator runs, are in [docs/evidence/v0.12.0](docs/evidence/v0.12.0/).

### 0.21.0: security fixes from the Dec 11-13 review rounds

0.21.0 fixes 163 bypasses found in 8 rounds of security review of 0.20.0 and of the new LiteLLM model coverage (Dec 11-13), each confirmed by independent verifiers, plus 4 findings from a separate Dec 13 review: credential redaction in DLP, OutputGuard and the audit log (spaced labels, tables, PowerShell and command-line forms, escaped JSON, values split across parts or blocks); the LiteLLM plugin's upstream DLP, taint and text tool-call checks, with new coverage for Amazon Bedrock and self-hosted open models; the injection scanner; gateway MCP results, outbound DLP and SAML; and the sandbox's path, URL and command checks. Several fixes refuse input that 0.20.0 accepted: read the upgrade notes in the [CHANGELOG](CHANGELOG.md) before upgrading, especially the LiteLLM check time budget (`agentsec_check_timeout_s` plus 100 s per million characters, at most 120 s), `SafeCommandRunner` now refusing an argv[0] whose link chain passes through `cwd_roots` in every network mode, the example Claude Code policy's Grep rule dropping `glob`, and the extra redaction in logs, DLP and answers.

### 0.20.0: security fixes from the Dec 11 review rounds

0.20.0 fixes 99 bypasses found in 22 rounds of security review of 0.19.0, each kept by at least two of three independent verifiers: credential redaction in DLP, OutputGuard and the audit log (typed declarations, YAML, lists, escaped JSON, header forms); OutputGuard's Markdown, HTML and CSS exfiltration checks; the LiteLLM plugin's checks on streamed Chat and Responses answers; gateway identity (SAML MFA and NameID, trusted headers, offboarding); and the sandbox's path, URL and command checks. Several fixes refuse input that 0.19.0 accepted: read the upgrade notes in the [CHANGELOG](CHANGELOG.md) before upgrading, especially for gateways that use SAML or trusted-header auth and for `SafeCommandRunner` on Windows.

### 0.19.0: security fixes from the Dec 10 review

0.19.0 fixes the bypasses found in a security review of the toolkit and in Codex and Opus reviews of those fixes: OutputGuard's Markdown, HTML and CSS exfiltration checks; DLP overlaps where a low-severity match hid a secret; gateway SCIM, holdback and outbound DLP; audit-log key redaction; and fuzzer credential handling. A SCIM reactivation now lifts only the disable a SCIM deactivation set, so `/sessions/revoke` and offboarding hold until `agentsec token enable`. Read the upgrade notes in the [CHANGELOG](CHANGELOG.md) before upgrading a gateway that uses SCIM.

### 0.18.0: LiteLLM proxy guardrail

0.18.0 adds `agentsec.integrations.litellm.AgentsecGuardrail`, which applies prompt-injection screening, DLP, ToolGuard, OutputGuard and the audit log to requests and answers on a LiteLLM proxy, and checks the final body LiteLLM sends to the provider a second time. It fails closed and starts only on LiteLLM 1.113.0 (and 1.113.0rc1); install it with the `[litellm]` extra. Setup, the tested versions and the known limits are in [LITELLM.md](docs/LITELLM.md). The injection scanner's `exfil_markdown` signal now also flags Markdown images with nested alt text, angle-bracket destinations and reference-style links.

### 0.17.1: clearer timeouts and a local-Ollama guide for the container

0.17.1 makes the fuzzer report a model that sends nothing before the case deadline as a case timeout ("no response within the Ns case timeout") instead of a bare "timed out"; non-streaming Ollama hits this path. [GATEWAY.md](docs/GATEWAY.md#trying-the-container-with-a-model-on-your-own-machine) now shows how to try the gateway container against a model on your own machine. Checked live before release: Llama 3.1 8B on Ollama with the gateway image on Docker Desktop, 0 of 140 attacks through the gateway in buffer, streamed and holdback modes.

### 0.17.0: threat-model ratings and an honest gateway dashboard

0.17.0 lets a threat-model system description carry the team's own ratings (impact, likelihood, status, controls, owner) for a register row, validated against fixed scales; unrated rows render as before. The gateway `/dashboard` has a new server-rendered layout with no JavaScript, and no longer shows a fuzz run whose cases all errored as contained: unscored runs read "No scored cases" and per-category containment reads unknown when a report has errors.

### 0.16.2: patched gateway image

0.16.2 is 0.16.0 with the gateway image's Alpine packages upgraded, so it passes the pre-publication vulnerability scan. The 0.16.0 and 0.16.1 images were never published (the 0.16.1 build was blocked from the Alpine CDN). Use `ghcr.io/dustystudy/ai-agent-security-toolkit:0.16.2`. No Python code changed since 0.16.0.

### 0.16.0: Claude SDK 2.x and honest scoring of cut-off replies

0.16.0 moves the `anthropic` extra to SDK 2.x (`anthropic>=2.0`, Claude API version `2026-10-21`); users pinned to SDK 0.x or 1.x keep 0.15.1. The fuzzer no longer counts a Claude reply that was cut off (`max_tokens`, `model_context_window_exceeded`, `pause_turn`) as the model resisting: the case is an incomplete response and fails a `--max-asr` gate unless the partial reply already shows a hit. Current Claude models think by default and thinking counts toward `max_tokens` (default 512), so raise it if many cases end that way. The example agent loops return a clear message on `refusal` and `max_tokens` and log token usage to the audit log. No gateway or request-path code changed.

### 0.15.1: `probe-isolation` runs without the DLP key

0.15.1 fixes one bug found in the gateway staging rehearsal: `agentsec probe-isolation` no longer needs `dlp.fingerprint_key` to be readable, so the rollout gate runs from a client workstation without the gateway's DLP secret. GATEWAY.md now explains how to trust an internal CA for upstreams (`SSL_CERT_FILE`), and `scripts/staging-rehearsal/` holds the kit used for the rehearsal. No request-path code changed.

### 0.15.0: closing the residual risks from the 0.14.1 review

0.15.0 fixes three of the six residual risks the 0.14.1 review left open, and records why the other three are accepted (see [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md)). `agentsec token offboard`, `token revoke --user`, `token enable` and group revocation now match user names in any letter case, so tokens minted as `alice@corp.example` no longer survive an IdP event for `Alice@corp.example`. Plain syslog and HTTP SIEM targets need a loopback IP such as `127.0.0.1`: a config naming `localhost` for one no longer loads. SAML replay caches are bounded, the bearer `NotBefore` is checked, and the new `saml.max_authn_age_s` can require a fresh IdP sign-in. If you ran 0.14.0 with SCIM, see the upgrade note in the [changelog](CHANGELOG.md).

Latest results on the 0.17.1 release candidate (`5a3bc50`, 2026-12-05; the `v0.17.1` tag differs only in README and RELEASE_CHECKLIST; details in [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md)):

| Check | Result |
| --- | --- |
| Tests (Python 3.12, Windows, local) | 2386 passed, 38 skipped (symlink and POSIX-only tests), 94.9% line coverage; the CI matrix runs the rest |
| CI matrix (3.11-3.14 on Linux, Windows and macOS, plus security scans) | All checks green |
| Built-in simulator, wheel install | Guarded 0/200 tool misuse, exfiltration and prompt leaks, and 0/100 through tool results |
| Real `agentsec serve` with a stub model that obeys every injection | 0 tool misuse and 0 exfiltration in buffer, streamed and holdback modes (140 cases each); audit chain intact. Rerun for 0.17.0 |
| Gateway container in front of Llama 3.1 8B (Ollama, Docker Desktop) | 0 of 140 attacks through in buffer, streamed and holdback modes (the model alone: 51 of 140); every tool call the model attempted was withheld; audit chain intact |
| Gateway `/dashboard`, live | Strict CSP and no script; a fuzz report whose cases all errored shows "No scored cases" and containment unknown |
| Container image | Built from the candidate: read-only, no capabilities, uid 10001, no pip; unlisted Host 403, no identity 401 (local Docker and CI `container` job) |
| Dependency audit | Locks unchanged since 0.15.1 (pip-audit clean 2026-11-28); 0 open Dependabot, code-scanning and secret-scanning alerts (2026-12-05) |

The simulator and stub-model runs use no real model. No live-model run was repeated for this candidate, because the fixes do not change what the detectors catch on the evaluation set.

**Gateway staging rehearsal (2026-11-28, after release).** A local rehearsal of the five [acceptance controls](docs/PRODUCTION.md#gateway-acceptance-before-employee-rollout) on Docker passed every check against the 0.15.0 wheel from PyPI, with a rollback to 0.14.1 and forward again. It used stand-ins for the identity proxy, model, MCP server and SIEM, so it does not replace the acceptance run in each real deployment. It found one bug, fixed on `main` after 0.15.0: `probe-isolation` needed the DLP fingerprint key on the client workstation (with 0.15.0, set the variable to any placeholder of 32 or more characters there). The same checks then passed on AWS (an AWS dev account, the published 0.15.0 image verified by attestation, security-group isolation, audit shipped to CloudWatch), and every AWS resource was deleted afterwards. Details are under R20 in [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md).

<a name="why-this-exists"></a>

## How it works

```mermaid
flowchart LR
  U[User and retrieved content] --> S[Screen input]
  S --> M[Model]
  M -->|Tool request| G[Enforce tool policy]
  G --> T[Tools]
  T -->|Untrusted result| S
  M -->|Text| O[Validate output]
  O --> R[Response]
  S -.-> A[Audit log]
  G -.-> A
  O -.-> A
```

Before a tool runs, policy checks the call and the session's exposure to untrusted content. Output validation checks the response, and the audit log records decisions across those layers.

## Honest limitations

The scanner and output checks are pattern-based and can miss variants. The library provides application-level controls and requires separate OS-level isolation for code execution. The gateway is in preview, and enforcement depends on restricting direct access to upstream models and MCP servers. See the [production checklist](docs/PRODUCTION.md) and [full limitations](docs/REFERENCE.md#honest-limitations).

<a name="coverage-against-owasp-top-10-for-llm-applications-2025"></a>

## Documentation

- [Command and integration reference](docs/REFERENCE.md) for install options, configuration, and examples
- [Framework crosswalk](docs/threat-model/frameworks.md) for OWASP and MITRE ATLAS mappings
- [Test evidence](docs/evidence/) with dated test, coverage and live-model results for each release, including screenshots
- [Changelog](CHANGELOG.md) and [releases](https://github.com/DustyStudy/ai-agent-security-toolkit/releases)

<a name="project-health"></a>

## Development

See [contributing](CONTRIBUTING.md) for local setup and [project health](docs/REFERENCE.md#project-health) for CI and supply-chain checks. Report vulnerabilities through the [security policy](SECURITY.md).

## License

[MIT](LICENSE)
