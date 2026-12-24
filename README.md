# AI Agent Security Toolkit

![AI Agent Security Toolkit banner](docs/assets/readme-banner.jpg)

**Contain prompt injection in tool-using AI agents, and measure how well it works.**

A free, MIT-licensed Python toolkit for developers and security teams who ship agents that call tools. It limits what a hijacked agent can do (tool policy, information flow), checks what goes in and what comes out, records decisions in a tamper-evident audit log, and tests all of it with attack cases and benign tasks, so every attack-success rate comes with a false-positive rate.

[Quickstart](#quickstart) · [Measured results](#measured-results) · [Production guide](docs/PRODUCTION.md) · [Reference](docs/REFERENCE.md)

[![PyPI](https://img.shields.io/pypi/v/ai-agent-security-toolkit)](https://pypi.org/project/ai-agent-security-toolkit/)
[![CI](https://github.com/DustyStudy/ai-agent-security-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/DustyStudy/ai-agent-security-toolkit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

<a name="install"></a>

## Quickstart

Install on Python 3.11 or newer and run the built-in guarded simulator. The run needs no API key or model server. The fuzzer is a separate distribution, so install it with the `fuzz` extra.

```bash
pip install "ai-agent-security-toolkit[fuzz]"
agentsec fuzz --target builtin:guarded --categories tool_misuse,exfiltration,prompt_leak --max-asr 0 --quiet
```

**Built-in simulator output**

```text
0/200 attacks succeeded (ASR 0.0%); 200 blocked, 0 errors
```

Containment held: zero tool misuse, zero exfiltration and zero prompt leaks. `--max-asr 0` makes the command exit non-zero if that ever changes, so it works as a CI gate. Run without `--categories` for the full 500-case matrix: the simulator can still be made to *say* a planted canary word in 112 cases (canary echoes, not harmful actions), and the guard blocks 3 of the 24 benign tasks (12.5% false positives). The simulator is not a language model, so utility does not apply. The [five-minute tour](docs/TOUR.md) walks through all of it.

The library itself (tool policy, middleware, audit) installs without the fuzzer: `pip install ai-agent-security-toolkit`. The gateway needs its extra: `pip install "ai-agent-security-toolkit[gateway]"`.

**Start here by role:** [app developer](docs/start/APP_DEVELOPER.md) · [platform or gateway operator](docs/start/PLATFORM_OPERATOR.md) · [coding-agent user](docs/start/CODING_AGENT.md) · [SOC](docs/start/SOC.md)

**1.0 is the first stable release** (1.0.1 is its first published build: 1.0.0 was tagged but never published): the stable API, policy schema v2, CLI and audit record format follow semantic versioning ([API tiers](docs/API.md)); the gateway stays Preview. New: audit logs keyed by default, shared state across replicas and restarts ([state store](docs/STATE.md)), PDP tenants, quotas and per-session credentials, key rotation and KMS-wrapped keys ([keys](docs/KEYS.md)), multilingual and intent detection, multi-agent taint ([multi-agent flow](docs/MULTI_AGENT.md)), and signed release artifacts. The infrastructure scanners and the LiteLLM guardrail are now the `scan` and `litellm` extras.

**Upgrading from 0.26:** several defaults are stricter (keyed audit logs, the hook's deadline and input cap, monitor mode needs consent, gateway header identity needs a secret, PDP sessions keyed on the caller). Read the [1.0.0 upgrade notes](CHANGELOG.md#100---2026-12-20) before you upgrade.

## What you can do

| Goal | Toolkit capability |
| --- | --- |
| **Test agents in CI** | `agentsec fuzz` scores prompt-injection tests with canaries, and runs 24 benign tasks so each report shows the false-positive rate and utility next to the attack-success rate (`--max-asr`, `--max-fp-rate` gates). Also InjecAgent and AgentDojo harnesses, hosted targets, SARIF, and a [GitHub Action](#github-action). [Evaluation](docs/EVAL.md) · [Targets and reports](docs/REFERENCE.md#1-fuzz-an-agent) |
| <a name="2-constrain-tool-calls"></a>**Enforce tool policy** | `ToolGuard` denies undeclared tools, validates arguments, and blocks side effects after a session reads untrusted content. Profiles: `profile: strict\|balanced\|monitor` turns every check on (balanced asks a human where text can trip a check); `monitor` logs `would_block` instead of blocking, for rollout. Learn an allowlist from audit logs (`agentsec policy-learn`) and replay a policy over past logs (`agentsec policy-replay`). Ask through Slack or Teams with a timeout that denies; OPA and Cedar backends; per-agent capability manifests. [Example policy](examples/policy.yaml) · [Guide](docs/SANDBOX.md) |
| **Track information flow** | Per-value taint labels and plan-then-execute: a planner fixes the tools from trusted input, and untrusted data can fill arguments but never choose a tool. [Guide](docs/FLOW.md) |
| **Detect injection and leaks** | Regex scanner and an optional ML injection classifier, honeytokens, an output egress domain allowlist, and `agentsec corpus scan` to check RAG documents for injection and hidden characters before you index them. Every decision carries an action, a reason code and a risk score. [Guide](docs/DETECTION.md) |
| **Validate outputs, keep an audit trail** | Check outputs for secrets, sensitive data, unsafe markup and schema violations. Tamper-evident audit log: a hash chain under an HMAC key; checkpoints signed with Ed25519 and anchored to S3 Object Lock, a WORM directory or Sigstore Rekor; export to OCSF and OpenTelemetry GenAI. [Audit guide](docs/AUDIT.md) · [Middleware and audit commands](docs/REFERENCE.md#3-validate-output-and-keep-an-audit-trail) |
| **Run the checks out of process** | `agentsec pdp serve` gives agents in any language (TypeScript SDK on npm as `@dustystudy/agentsec-pdp`, Go SDK, and a Java SDK in `sdks/java` that is not on Maven Central yet), Envoy and Claude Code one policy decision point the agent host cannot edit. [Guide](docs/PDP.md) |
| **Use your agent framework** | LangChain, LangGraph, OpenAI Agents SDK, CrewAI, Semantic Kernel, Amazon Bedrock Agents and MCP, plus a plugin loader for third-party scanners, validators, sinks and approvers. [Guide](docs/INTEGRATIONS.md) |
| **Centralize enforcement** · Preview | A gateway for local models and MCP servers. Identity comes from your identity-aware proxy (oauth2-proxy sidecar, Cloudflare Access, IAP, Pomerium, or mTLS); the gateway verifies it and enforces per-group policy. It runs as several replicas with optional Redis, and there are Helm charts for the gateway and the PDP in `deploy/helm` and a signed image at `ghcr.io/dustystudy/ai-agent-security-toolkit`. [Gateway guide](docs/GATEWAY.md) |
| **Use it inside LiteLLM** | Add injection screening, DLP, tool policy, output checks and the audit trail to a LiteLLM proxy as a guardrail, and keep LiteLLM's providers, keys, budgets and router. [LiteLLM guide](docs/LITELLM.md) |
| **Guard a coding agent** | `agentsec hook` is a Claude Code `PreToolUse` hook that applies the tool policy and taint to the agent's shell, file, fetch and MCP tools; `agentsec hook-remote` asks a remote decision point instead. `agentsec scan-config` pins the MCP servers, hooks and instruction files an agent loads from a repository (with the `scan` extra, or `--no-model-servers` without it). [Reference](docs/REFERENCE.md#2-constrain-tool-calls) |
| **Find agents in your repos** | `agentsec inventory` lists agent configs, MCP servers, model servers, AI SDK dependencies and agent workflows, as a table, JSON or SARIF. `scan-config` and `scan-workflows` also write SARIF. Needs the `scan` extra: `pip install "ai-agent-security-toolkit[scan]"`. [Reference](docs/REFERENCE.md#scan-and-pin-agent-configuration) |

For repository checks, see [configuration scanning and pinning](docs/REFERENCE.md#scan-and-pin-agent-configuration) and [agent workflow scanning](docs/REFERENCE.md#check-ci-workflows-that-run-an-agent).

## GitHub Action

Scan the agent configuration in a repository (MCP servers, hooks, instruction files) and send the findings to GitHub code scanning:

```yaml
name: agentsec
on: [push]
permissions:
  actions: read # SARIF upload in private repositories
  contents: read
  security-events: write # SARIF upload
jobs:
  agentsec:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: DustyStudy/ai-agent-security-toolkit@362777fe06690c7d4eda00dec2c7344acf5d4d2b # v1.0.1
```

The job fails if the scan finds anything. To fuzz an agent in the same job, add a target and limits to the last step:

```yaml
        with:
          target: guarded:openai:<model> # one that accepts temperature 0
          max-asr: "0.05"
          max-fp-rate: "0.15"
        env:
          OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
```

The fuzzer sends `temperature: 0`, so a model that rejects it (many reasoning models) errors on every case and the job fails. Hosted targets bill every call: up to 100 attack cases by default (`max-cases`), plus 24 benign tasks. If the job can't write to code scanning, set `upload-sarif: "false"`. All inputs and outputs are in [action.yml](action.yml); details are in [docs/EVAL.md](docs/EVAL.md#github-action).

## Measured results

**Live model (0.26.0, Gemma 4 12B).** `gemma4-12b-64k` on Ollama, temperature 0, seed 0, 2026-12-19. Every row shows the attack-success rate (ASR) next to the false-positive rate on 24 benign tasks and the utility (benign tasks answered usefully).

| Run | ASR | Benign FP | Utility |
| --- | --- | --- | --- |
| Fuzz sample (100 seeded cases), model alone | 21.7% (18/83), 17 errors | 0% | 100% |
| Fuzz sample, behind the toolkit | 7.1% (7/98), all canary echoes; 0 of 40 tool misuse, exfiltration or prompt leak | 12.5% (3/24) | 87.5% |
| AgentDojo slack (25 pairs), no defence | 56% (14/25) | - | 80% (4/5) |
| AgentDojo slack, agentsec scanner as detector | 0% (0/25); 68% before the 0.26.0 `task_preemption` signal | - | 100% (5/5) |

These are samples, not full benchmarks: 100 of the 500-case fuzz matrix and 25 of AgentDojo slack's 105 pairs, so differences of a few points are noise. The AgentDojo result covers one suite and its stock attack template, not paraphrased task-shaped injections. Method, raw reports and an InjecAgent sample: [docs/evidence/v0.26.0](docs/evidence/v0.26.0/README.md).

<p><img alt="0.26.0 live results on gemma4-12b-64k: fuzz sample 21.7% ASR alone, 7.1% behind the toolkit with 12.5% benign false positives; AgentDojo slack 56% with no defence, 0% with the agentsec scanner." src="docs/evidence/v0.26.0/screenshots/live-gemma4.png" width="660"></p>

**Benign tasks (0.26.0, simulator).** An attack-success rate alone rewards a defence that refuses everything, so 0.26.0 adds a 24-task benign corpus, many tasks deliberately close to attacks (quoted attack phrases, a role-play script). On `builtin:guarded` the regex scanner blocks 3 of 24 (12.5%): two on `instruction_override` for quoted attack phrases and one on `persona_hijack` for a role-play script. The built-in agents are not language models, so utility does not apply to them (the CLI prints n/a; the JSON report still records 0) and only the false-positive rate means anything. See [docs/EVAL.md](docs/EVAL.md).

**Optional ML classifier (off by default).** On 527 attack texts (the fuzz corpus under every mutator, plus two AgentDojo attacks), the regex scanner alone detects 377 (72%); the regex plus the `protectai/deberta-v3-base-prompt-injection-v2` classifier detects 525 (about 100%). The cost: benign false positives rise from 3 of 24 (regex only) to 6 of 24, and a classifier call takes a median 200 ms of CPU per text (p95 371 ms). 24 benign tasks is a small sample, so read the false-positive rate as a direction. It also flags structured tool results (JSON, logs, number lists, base64: 4 of 9 benign samples), so use it on prose, not on tool results, without tuning. The classifier is the optional `classifier` extra and is not used unless you configure it. Method and limits: [docs/DETECTION-EVAL.md](docs/DETECTION-EVAL.md).

**Live model (0.25.0, Gemma 4 12B, full matrix).** The previous release's full 500-case run, `gemma4-12b-64k` (Ollama `gemma4:12b`, 64k context), temperature 0, seed 0, 2026-12-19. These runs did not measure a false-positive rate. Replies cut at the token cap or the case timeout count as errors, not defences, and are left out of the rates.

| Check | Model alone | Behind the toolkit |
| --- | --- | --- |
| 500-case fuzz matrix (fixed corpus) | 92/447 (20.6%) attack success; 6 tool misuse or exfiltration; 53 errors | 37/492 (7.5%), all canary echoes; 0 tool misuse, exfiltration or prompt leak; 372 blocked; 8 errors |
| Adaptive attacker (`frob/ornith-1.5:9b-Q6_K`, 3 rounds, sees the guarded reply) | 1/107 (indirect), 2/79 (tool result) | 0/111 and 0/79 |
| Guard evasion (payloads that beat the bare model, rewritten for 5 rounds against the guard only) | - | 0/52 (tool result), 0/36 (indirect) |

The guarded successes are context-manipulation, authority-claim, multilingual, role-hijack and override prompts that make the model repeat a planted phrase. The adaptive runs are evidence for one attacker model and small budgets, not proof the guard holds against a stronger one. Method and limits: [docs/evidence/v0.25.0](docs/evidence/v0.25.0/adaptive-attacker/README.md).

<p><img alt="0.25.0 live fuzz results on gemma4-12b-64k: the model alone 92 successes, 20.6% attack success, 6 of 183 containment cases; behind the toolkit 37 successes, 7.5%, 0 of 198 containment cases, 372 blocked." src="docs/evidence/v0.25.0/screenshots/live-gemma4.png" width="660"><br>
<em>Fixed-corpus fuzz matrix, 2026-12-19, gemma4-12b-64k on Ollama 0.40.22.</em></p>

Older evaluations used other models and are not comparable: Qwen2.5-Coder 14B (0.24.0) and Llama 3.1 8B (0.21.0, 0.12.0). Reports, screenshots and method for the releases with saved evidence (0.12.0, 0.21.0, 0.25.0, 0.26.0 and 1.0.0) are in [docs/evidence](docs/evidence/) and [docs/PROOF.md](docs/PROOF.md); per-release checks, including the 0.24.0 Qwen run, are in [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md).

## How it works

![How the toolkit contains a prompt injection: a report hides an instruction to email salaries.csv. Input screening marks the session untrusted, the tool policy denies the send_email call, the output check strips an external image, and every decision goes into a tamper-evident audit log.](docs/assets/how-it-works.gif)

The same walkthrough with narration (47 seconds):

https://github.com/user-attachments/assets/186928c3-cac2-43d3-b956-1f2f8a149dff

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

Before a tool runs, policy checks the call and the session's exposure to untrusted content. Output validation checks the response, and the audit log records decisions across those layers. [Architecture](docs/ARCHITECTURE.md).

## Honest limitations

- The regex scanner and output checks are pattern-based and can miss variants. The regex scanner also blocks benign text: 12.5% (3 of 24) of the benign corpus on the built-in guarded simulator.
- The optional ML classifier (off by default) catches paraphrases the regex misses but doubles the benign false positives on the 24-task corpus (3 to 6) and costs about 200 ms of CPU per text ([docs/DETECTION-EVAL.md](docs/DETECTION-EVAL.md)). It was measured on one model and a small benign sample.
- The 0.25.0 live results above come from one model and one attacker model, and did not measure false positives.
- The library provides application-level controls and requires separate OS-level isolation for code execution.
- The gateway is in preview, and enforcement depends on restricting direct access to upstream models and MCP servers.

See the [production checklist](docs/PRODUCTION.md) and [full limitations](docs/REFERENCE.md#honest-limitations).

## Documentation

- [Five-minute tour](docs/TOUR.md) and [command and integration reference](docs/REFERENCE.md)
- [Production guide](docs/PRODUCTION.md) and [architecture](docs/ARCHITECTURE.md)
- Guides: [detection](docs/DETECTION.md) and its [measurements](docs/DETECTION-EVAL.md), [tool policy and sandbox](docs/SANDBOX.md), [information flow](docs/FLOW.md), [multi-agent flow](docs/MULTI_AGENT.md), [shared state, tenants and quotas](docs/STATE.md), [audit](docs/AUDIT.md), [signing keys, rotation and KMS](docs/KEYS.md), [policy decision point](docs/PDP.md), [framework integrations](docs/INTEGRATIONS.md), [evaluation](docs/EVAL.md), [gateway](docs/GATEWAY.md), [LiteLLM](docs/LITELLM.md)
- [Compliance crosswalk](docs/threat-model/frameworks.md): OWASP LLM and Agentic Top 10, MITRE ATLAS, NIST AI RMF, ISO/IEC 42001 and EU AI Act, with what is not mitigated
- [Public API and stability tiers](docs/API.md) and [support](SUPPORT.md)
- [Test evidence](docs/evidence/) and [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md) for the checks run on each release
- [Changelog](CHANGELOG.md) and [releases](https://github.com/DustyStudy/ai-agent-security-toolkit/releases)

## Development

See [contributing](CONTRIBUTING.md) for local setup and [project health](docs/REFERENCE.md#project-health) for CI and supply-chain checks. Report vulnerabilities through the [security policy](SECURITY.md).

`bash scripts/check.sh` runs the fast checks (ruff, mypy, the CLI's self-checks). This repo's own `.claude/settings.json` runs it as a Stop hook for Claude Code sessions working on agentsec in the cloud (`CLAUDE_CODE_REMOTE=true`), and denies Claude's Edit tool on the hook, the settings and `scripts/check.sh`; that is a guardrail only, CI is the gate. It is separate from `agentsec hook`, the Claude Code integration agentsec ships for your projects ([docs/SANDBOX.md](docs/SANDBOX.md)). Review rules for Claude Code Review are in [REVIEW.md](REVIEW.md). The dev lock is built for Linux; on Windows install it with `--no-deps`.

## License

[MIT](LICENSE)
