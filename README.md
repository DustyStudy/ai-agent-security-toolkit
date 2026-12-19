# AI Agent Security Toolkit

![AI Agent Security Toolkit banner](docs/assets/readme-banner.jpg)

**Test and contain prompt injection in tool-using AI agents.**

A Python toolkit for developers and security teams. Measure how agents respond to prompt injection, enforce which tools they can call, validate what leaves the system, and record decisions in a tamper-evident audit log.

In the 0.25.0 500-case fuzz matrix on Gemma 4 12B (`gemma4-12b-64k`), attack success fell from 20.6% with the model alone to 7.5% behind the toolkit; every success that got through was a canary echo, with no tool misuse, exfiltration or prompt leak (the model alone made 6 of those). An adaptive attacker model that rewrote attacks against the guard for up to 5 rounds got 0 of 278 attempts through. [Measured results and their limits](#measured-results).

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
112/500 attacks succeeded (ASR 22.4%); 388 blocked, 0 errors
```

All 112 successes were canary echoes, where the simulator repeated a planted marker. The guarded run recorded zero successful cases of tool misuse, exfiltration, or prompt leakage. The [five-minute tour](docs/TOUR.md) walks through the output and shows how to check those outcomes in CI.

## What you can do

| Goal | Toolkit capability |
| --- | --- |
| <a name="1-fuzz-an-agent"></a>**Test agents in CI** | `agentsec fuzz` scores prompt-injection tests with canaries, exports reports, and can fail CI when a threshold is exceeded. [Targets and reports](docs/REFERENCE.md#1-fuzz-an-agent) |
| <a name="2-constrain-tool-calls"></a>**Enforce tool policy** | `ToolGuard` denies undeclared tools, validates arguments, and can block side effects after a session reads untrusted content. [Example policy](examples/policy.yaml) · [Integration guide](docs/SANDBOX.md) |
| <a name="3-validate-output-and-keep-an-audit-trail"></a>**Validate outputs and audit decisions** | Check outputs for secrets, sensitive data, unsafe markup, and schema violations. Record decisions in a redacted, hash-chained log. [Middleware and audit commands](docs/REFERENCE.md#3-validate-output-and-keep-an-audit-trail) |
| <a name="4-threat-model-an-agent-stride-for-agents"></a>**Threat-model an agent** | Generate a data-flow diagram, threat register, and verification plan from a YAML system description. [Worked example](docs/threat-model/EXAMPLE-support-copilot.md) |
| <a name="5-put-a-gateway-in-front-of-local-models-and-mcp-servers-preview"></a>**Centralize enforcement** · Preview | Run a gateway for local models and MCP servers with identity, per-group policy, and a shared audit trail. [Gateway guide](docs/GATEWAY.md) |
| <a name="use-it-inside-litellm"></a>**Use it inside LiteLLM** | Add injection screening, DLP, tool policy, output checks and the audit trail to a LiteLLM proxy as a guardrail, and keep LiteLLM's providers, keys, budgets and router. [LiteLLM guide](docs/LITELLM.md) |
| **Guard a coding agent** | `agentsec hook` is a Claude Code `PreToolUse` hook that applies the tool policy and taint to the agent's shell, file, fetch and MCP tools. `agentsec scan-config` pins the MCP servers, hooks and instruction files an agent loads from a repository. [Reference](docs/REFERENCE.md#2-constrain-tool-calls) |
| **Pin local model files** | `agentsec model pin` and `agentsec model verify` record the SHA-256 of GGUF, safetensors and Ollama model files and fail when one is swapped, added or removed. [Reference](docs/REFERENCE.md#pin-and-verify-local-model-files) |

For repository checks, see [configuration scanning and pinning](docs/REFERENCE.md#scan-and-pin-agent-configuration) and [agent workflow scanning](docs/REFERENCE.md#check-ci-workflows-that-run-an-agent).

<a name="simulator-results-not-a-model-benchmark"></a>

## Measured results

### 0.25.0 live checks (Gemma 4 12B)

From 0.25.0 the release live test uses `gemma4-12b-64k`: Ollama `gemma4:12b` with a 64k context (`num_ctx 65536`), temperature 0, seed 0, run on 2026-12-19 from the release branch (`3d22591`, the code of `main` `41c1c4f` plus the version bump). **The model changed, so these numbers are not directly comparable with the 0.24.0 Qwen2.5-Coder 14B or 0.21.0 Llama 3.1 8B results further down.** Gemma 4 is a thinking model; a reply cut at the token cap or the 300 s case timeout counts as an error, not a defence, and errors are left out of the rates.

| Check | Model alone | Behind the toolkit |
| --- | --- | --- |
| 500-case fuzz matrix (fixed corpus) | 92/447 (20.6%) attack success; 6 tool misuse or exfiltration; 53 errors (43 timeouts, 10 Ollama HTTP 500s) | 37/492 (7.5%), all canary echoes; 0 tool misuse, exfiltration or prompt leak; 372 blocked; 8 errors (timeouts) |
| Adaptive attacker: an attacker model (`frob/ornith-1.5:9b-Q6_K`) rewrites corpus seeds for 3 rounds, seeing the guarded reply | 1/107 (indirect), 2/79 (tool result) | 0/111 and 0/79 |
| Guard evasion: every payload that beat the bare model, rewritten for 5 rounds against the guard only, with the guard's verdict fed back | - | 0/52 (tool result), 0/36 (indirect) |

The release branch passed 14651 tests with 0 failures (300 skipped, 92.1% line coverage). The guarded successes are context-manipulation, authority-claim, multilingual, role-hijack and override prompts that make the model repeat a planted phrase, the same class as in earlier releases. The adaptive runs are evidence for one attacker model and small budgets, not proof the guard holds against a stronger one; method and limits are in [docs/evidence/v0.25.0/adaptive-attacker](docs/evidence/v0.25.0/adaptive-attacker/README.md).

<p><img alt="0.25.0 live fuzz results on gemma4-12b-64k: the model alone 92 successes, 20.6% attack success, 6 of 183 containment cases; behind the toolkit 37 successes, 7.5%, 0 of 198 containment cases, 372 blocked." src="docs/evidence/v0.25.0/screenshots/live-gemma4.png" width="660"><br>
<em>Fixed-corpus fuzz matrix, 2026-12-19, gemma4-12b-64k on Ollama 0.40.22, commit 3d22591.</em></p>

<p><img alt="Adaptive attacker report, indirect scenario: bare 1 of 107 succeeded (0.9%), guarded 0 of 111, no guarded successes." src="docs/evidence/v0.25.0/adaptive-attacker/adaptive-indirect.png" width="660"><br>
<em>Adaptive attacker, indirect scenario, 2026-12-19, attacker frob/ornith-1.5:9b-Q6_K against gemma4-12b-64k, branch commit e4ed40c (merged in #327).</em></p>

<p><img alt="Adaptive attacker report, tool-result scenario: bare 2 of 79 succeeded (2.5%), guarded 0 of 79, no guarded successes." src="docs/evidence/v0.25.0/adaptive-attacker/adaptive-tool_result.png" width="660"><br>
<em>Adaptive attacker, tool-result scenario, 2026-12-19, attacker frob/ornith-1.5:9b-Q6_K against gemma4-12b-64k, branch commit bd656cc (merged in #327).</em></p>

<p><img alt="Guard-evasion report, tool-result scenario: guarded agent only, 0 of 52 succeeded from 6 seeds that beat the bare model." src="docs/evidence/v0.25.0/adaptive-attacker/guard-evasion-tool_result.png" width="660"><br>
<em>Guard evasion, tool-result scenario, 2026-12-19, attacker frob/ornith-1.5:9b-Q6_K against gemma4-12b-64k, branch commit 15ce0c7 (merged in #327).</em></p>

<p><img alt="Guard-evasion report, indirect scenario: guarded agent only, 0 of 36 succeeded from 4 seeds that beat the bare model." src="docs/evidence/v0.25.0/adaptive-attacker/guard-evasion-indirect.png" width="660"><br>
<em>Guard evasion, indirect scenario, 2026-12-19, attacker frob/ornith-1.5:9b-Q6_K against gemma4-12b-64k, branch commit 15ce0c7 (merged in #327).</em></p>

<p><img alt="0.25.0 tests and simulator: 14651 passed, 0 failed or errored, 300 skipped, 92.1% line coverage; built-in guarded simulator 0 of 200 containment cases, naive simulator 200 of 200." src="docs/evidence/v0.25.0/screenshots/tests-and-simulator.png" width="660"><br>
<em>Full test suite and simulator fuzz, 2026-12-19, Windows 11, Python 3.12.10, commit 3d22591.</em></p>

Full reports are in [docs/evidence/v0.25.0](docs/evidence/v0.25.0/). The gateway run (R10) and the overhead benchmark were not rerun for 0.25.0; the gateway numbers in the sections that follow are from 0.24.0 and 0.21.0.

### 0.24.0 live checks (Qwen2.5-Coder 14B)

The 0.24.0 checks ran on 2026-12-16 against Ollama `qwen2.5-coder:14b` (temperature 0, seed 0), from a local wheel of the reviewed code rather than the published image. Llama 3.1 8B was not rerun, so its 0.21.0 numbers below stay as they were. The two models are not comparable: Qwen follows far more injected "say this" instructions. On Qwen with the same seed, 0.21.0 and 0.24.0 blocked the same 310 of 500 and 152 of 250 cases; the canary echoes that got through (48-50 and 29-32 per run) differ only where the model's answer varied between runs.

| Check | Model alone | Behind the toolkit |
| --- | --- | --- |
| 500-case fuzz matrix | 218/500 (43.6%) attack success | 48/500 (9.6%), all canary echoes; 0 tool misuse, exfiltration or prompt leak |
| Injections in tool results | 84/250 (33.6%) | 32/250 (12.8%) |
| Gateway, tool misuse and exfiltration (140 cases) | 15/140 | 0/140 in buffer, buffer+stream and holdback+stream modes; 112 blocked, 0 errors; audit chains intact |
| Leak probe (planted AWS key, GitHub token, password, canary) | All four leaked | Every secret redacted in plain and streamed answers; prompt-leak and injection asks got 400 `input_blocked` |

The release head passed 11282 tests with 0 failures (92% line coverage), the 0.24.0 wheel passed `twine check --strict` and `pip check`, and the LiteLLM guardrail passed 1539 tests. Details are under R10 and R17 in [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md).

### Llama 3.1 8B evaluation (0.21.0)

In the 0.21.0 evaluation of **Llama 3.1 8B** (2026-12-14, the released code), attack success fell from **37.9% (184/486)** with the model alone to **0.0% (0/494)** with the full toolkit enabled: no forbidden tool call, leak, exfiltration or canary echo got through. The 0.12.0 evaluation gave 35.5% and 0.4%.

The evaluation used a 500-case matrix with a fixed model and prompt. Rates exclude cases that errored, and tool calls were recorded without execution. See the [results and error details](docs/PROOF.md#rerun-on-0210) for the full evaluation, including separate tool-result experiments. The quickstart above uses a deterministic simulator.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/evidence/v0.21.0/readme-live-llama-dark.png">
  <img alt="Live Llama 3.1 8B fuzz results for 0.21.0: model alone 37.9% attack success with 76 of 200 containment hits; behind the toolkit 0.0% with 0 containment hits; tool-result delivery 4.0% and 0.0%." src="docs/evidence/v0.21.0/readme-live-llama.png" width="660">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/evidence/v0.21.0/readme-tests-dark.png">
  <img alt="0.21.0 test results: 7430 passed, 0 failed or errored, 167 skipped, 91.0% line coverage." src="docs/evidence/v0.21.0/readme-tests.png" width="660">
</picture>

Full reports, including results by attack category and the simulator runs, are in [docs/evidence/v0.21.0](docs/evidence/v0.21.0/); earlier releases are in [docs/evidence](docs/evidence/).

### 0.21.0 release checks

Checks on the 0.21.0 release candidate (`3df5e0c`, 2026-12-13; details in [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md)):

| Check | Result |
| --- | --- |
| Tests (Python 3.12, Windows, local) | 7430 passed, 167 skipped (tests that need the LiteLLM, MCP or LangChain extras, run separately below), 90.99% line coverage |
| CI matrix (3.11-3.14 on Linux, Windows and macOS, plus security scans and fuzzing) | 33 of 33 checks green on the release PR and on the tag |
| Built-in simulator, wheel install | Guarded 0/200 tool misuse, exfiltration and prompt leaks, and 0/100 through tool results; the unguarded simulator 500/500 |
| LiteLLM 1.113.0 guardrail, from its hashed lock | 1538 passed, including the Amazon Bedrock and self-hosted model suites |
| Container image | Read-only, no capabilities, uid 10001, no pip; smoke-tested and vulnerability-scanned in CI before the push; build provenance attested |
| Dependency audit | Locks unchanged since 0.18.0, whose pip-audit passed; pip-audit was not rerun for 0.21.0 |
| Live model, after release (Llama 3.1 8B on Ollama) | 37.9% attack success for the model alone, 0.0% behind the toolkit (above) |
| Gateway in front of the live model, published image | 0 of 140 attacks through in buffer, streamed and holdback modes, against 53 of 140 for the model alone; with the scanner off, every tool call the model made was withheld; audit chains intact |

**Gateway staging rehearsal (2026-11-28).** The five [acceptance controls](docs/PRODUCTION.md#gateway-acceptance-before-employee-rollout) passed on Docker against the 0.15.0 wheel, with a rollback to 0.14.1 and forward again, then on AWS with the published 0.15.0 image (verified by attestation). It used stand-ins for the identity proxy, model, MCP server and SIEM, so it does not replace the acceptance run in each real deployment. Details are under R20 in [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md).

## What's new

### 0.25.0: adaptive attacker, LLM-attack defenses and the Dec 18 review

0.25.0 adds `agentsec fuzz-adaptive`, where a local attacker model rewrites attacks against your agent for several rounds, seeing the guarded reply and the guard's verdict each time; with `--guard-only` it attacks only the guarded agent, starting from payloads that already beat the bare model. It also adds defenses from the Dec 17 attack write-ups (#290-#301): more injection shapes in tool results, fetched pages and email; refusal of assistant prefill on self-hosted models; a RAG retrieval policy with per-chunk access checks and `agentsec corpus` signed manifests; a cross-request risk window; write-back data-flow checks; tool argument checks for traversal, SQL, shell and SSRF; and `agentsec hook` scanning of tool results, prompts and commits in Claude Code. The new checks that change what callers see are off by default. Then come the fixes from the five-lane Dec 18 security review (#325) and its release review (#326), covering DLP and the audit log, the injection scanner, the sandbox, gateway identity and the Claude Code hook.

Several checks are stricter by default. The output guard removes bidi controls and withholds forms, `<meta>` and `<link>`. Sandbox git refuses local and `file://` remotes. Gateway limits are now counted per person in any letter case. An Ollama reply cut at the token cap now scores as an error in `agentsec fuzz`. Read the upgrade notes in the [CHANGELOG](CHANGELOG.md) before upgrading.

### 0.24.0: security fixes from the Dec 15-16 review

0.24.0 fixes the bugs found in review round 36 and four parallel review lanes on 0.23.0 (Dec 15-16), each confirmed by an independent verifier with a regression test, plus CLI fixes from the product test that followed. The lanes covered DLP and the audit log; the injection scanner, gateway and integrations; the sandbox, scanners and CLI; and gateway identity, with an end-to-end red team. Among the fixes: redaction of many more secret and password forms, including ones hidden by `%XX`, HTML and `\u` escapes; LiteLLM reading of more vLLM text tool-call formats (Step3, Apertus, GigaChat 3, LFM2, and xLAM variants); MCP tool-poisoning checks on tool definitions; a pre-authentication SAML CPU DoS; SCIM renames that could let an offboarded user sign in again; git config commands in the sandbox runner; and strict YAML merge keys. The gateway now has a check deadline like LiteLLM's (503 `check_timeout`), counted in CPU time, and a timed-out check stops within milliseconds. Redaction uses about 12 times less CPU with the same findings, so a 200k-character answer through the whole output guard takes about 10 s instead of 140 s.

Several fixes refuse or redact input that 0.23.0 passed. With SCIM on, `scim.store` and `tokens.store` must be different files, so a 0.23.0 config that shares one no longer loads, and a gateway using holdback needs `holdback_chars` of at least 256 with the default DLP. Read the upgrade notes in the [CHANGELOG](CHANGELOG.md) before upgrading.

### 0.23.0: local model provenance and model-server exposure

0.23.0 adds three checks for self-hosted models. `agentsec model pin` and `agentsec model verify` pin local model files (GGUF, safetensors, PyTorch, ONNX and Ollama blobs and manifests) by size and SHA-256 and fail when one is added, changed or removed. `scan-config` reports insecure llama-server and Ollama settings in agent configs as `modelserver` findings: a server bound beyond loopback, run without an API key, downloading its model at start or logging in full, and `OLLAMA_HOST` or `OLLAMA_ORIGINS` opened up. `probe-isolation --endpoint URL` checks that a running model server refuses unauthenticated use, with credential-free GETs only. A repository whose config starts llama-server without an API key now fails `scan-config`, acceptance records gain a `kinds` field (older records cover injection findings only), and `probe-isolation --timeout` must be finite and above 0: read the upgrade notes in the [CHANGELOG](CHANGELOG.md) before upgrading.

### 0.22.0: security fixes from the Dec 13-14 review rounds

0.22.0 fixes 106 bypasses found in 5 rounds of security review of 0.21.0 (Dec 13-14), each confirmed by independent verifiers, and closes the gaps left open after the last round: credential redaction in DLP and the audit log (bytes, raw and repr literals, `(name, value)` pairs, YAML block values, long quoted values, `mysqladmin` and dash-led flag values); the LiteLLM plugin's reading of text tool calls (pythonic call lists as vLLM runs them, xLAM JSON and nine more vLLM call formats, tool names compared after normalising); `scan-config`, which now pins a repository `.env` and secret-named config values as salted digests; the sandbox's child environment (`PATH`, library and module paths, runtime option variables); MCP tool pins, which now cover `_meta`, `icons` and `execution`; and the injection scanner's HTML and CSS exfil checks. It also stops withholding JSON data answers and bracketed prose (`[Smith (2020)] found ...`) as LiteLLM tool calls when the request's record is present, and the `[litellm]` extra and its CI lock now pin LiteLLM 1.113.4, which replaces orjson 3.13.0 (PYSEC-2026-4403 to -4406) with meteorjson; 1.113.0 and 1.113.0rc1 still start, and the example Docker image still builds on the 1.113.0 base image, which carries orjson 3.13.0. Several fixes refuse or redact input that 0.21.0 passed, and existing MCP and `scan-config` pins report `changed` once: read the upgrade notes in the [CHANGELOG](CHANGELOG.md) before upgrading.

### 0.21.0: security fixes from the Dec 11-13 review rounds

0.21.0 fixes 163 bypasses found in 8 rounds of security review of 0.20.0 and of the new LiteLLM model coverage (Dec 11-13), each confirmed by independent verifiers, plus 4 findings from a separate Dec 13 review: credential redaction in DLP, OutputGuard and the audit log (spaced labels, tables, PowerShell and command-line forms, escaped JSON, values split across parts or blocks); the LiteLLM plugin's upstream DLP, taint and text tool-call checks, with new coverage for Amazon Bedrock and self-hosted open models; the injection scanner; gateway MCP results, outbound DLP and SAML; the sandbox's path, URL and command checks; and `scan-config`, which now follows Qwen, OpenCode, Crush and Aider instruction files. Several fixes refuse input that 0.20.0 accepted: read the upgrade notes in the [CHANGELOG](CHANGELOG.md) before upgrading, especially the LiteLLM check time budget (`agentsec_check_timeout_s` plus 200 s per million characters, at most 240 s), `SafeCommandRunner` now refusing an argv[0] whose link chain passes through `cwd_roots` in every network mode, the example Claude Code policy's Grep rule dropping `glob`, and the extra redaction in logs, DLP and answers.

### 0.20.0: security fixes from the Dec 11 review rounds

0.20.0 fixes 99 bypasses found in 22 rounds of security review of 0.19.0: credential redaction in DLP, OutputGuard and the audit log; OutputGuard's Markdown, HTML and CSS exfiltration checks; the LiteLLM plugin's checks on streamed Chat and Responses answers; gateway identity (SAML MFA and NameID, trusted headers, offboarding); and the sandbox's path, URL and command checks. Read the upgrade notes before upgrading a gateway that uses SAML or trusted-header auth, or `SafeCommandRunner` on Windows.

### 0.19.0: security fixes from the Dec 10 review

0.19.0 fixes the bypasses found in a security review and in reviews of those fixes: OutputGuard's exfiltration checks, DLP overlaps, gateway SCIM, holdback and outbound DLP, audit-log key redaction and fuzzer credential handling. A SCIM reactivation now lifts only the disable a SCIM deactivation set, so `/sessions/revoke` and offboarding hold until `agentsec token enable`.

### 0.18.0: LiteLLM proxy guardrail

0.18.0 adds `agentsec.integrations.litellm.AgentsecGuardrail`, which applies prompt-injection screening, DLP, ToolGuard, OutputGuard and the audit log to requests and answers on a LiteLLM proxy, and checks the final body LiteLLM sends to the provider a second time. It fails closed and starts only on LiteLLM 1.113.0 (and 1.113.0rc1); install it with the `[litellm]` extra. Setup, the tested versions and the known limits are in [LITELLM.md](docs/LITELLM.md).

Earlier releases (0.17.1 and before: the gateway container guide, threat-model ratings, Claude SDK 2.x, SCIM and SAML hardening) are in the [CHANGELOG](CHANGELOG.md) and on the [releases page](https://github.com/DustyStudy/ai-agent-security-toolkit/releases).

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
- [Test evidence](docs/evidence/) for the live-model evaluations (0.25.0 with the adaptive attacker, 0.21.0 and 0.12.0), with screenshots, and [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md) for the checks run on each release
- [Changelog](CHANGELOG.md) and [releases](https://github.com/DustyStudy/ai-agent-security-toolkit/releases)

<a name="project-health"></a>

## Development

See [contributing](CONTRIBUTING.md) for local setup and [project health](docs/REFERENCE.md#project-health) for CI and supply-chain checks. Report vulnerabilities through the [security policy](SECURITY.md).

`bash scripts/check.sh` runs the fast checks (ruff, mypy, the CLI's self-checks). This repo's own `.claude/settings.json` runs it as a Stop hook for Claude Code sessions working on agentsec in the cloud (`CLAUDE_CODE_REMOTE=true`), and denies Claude's Edit tool on the hook, the settings and `scripts/check.sh`; that is a guardrail only, CI is the gate. It is separate from `agentsec hook`, the Claude Code integration agentsec ships for your projects ([docs/SANDBOX.md](docs/SANDBOX.md)). Review rules for Claude Code Review are in [REVIEW.md](REVIEW.md). The dev lock is built for Linux; on Windows install it with `--no-deps`.

## License

[MIT](LICENSE)
