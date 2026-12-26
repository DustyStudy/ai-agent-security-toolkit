# AI Agent Security Toolkit

![AI Agent Security Toolkit banner](docs/assets/readme-banner.jpg)

**Contain prompt injection in tool-using AI agents, and measure how well it works.**

A free, MIT-licensed Python toolkit for developers and security teams who ship agents that call tools. It limits what a hijacked agent can do, checks what goes in and what comes out, keeps a tamper-evident audit log, and tests all of it with attack cases and benign tasks, so every attack-success rate comes with a false-positive rate.

[Quickstart](#quickstart) · [Measured results](#measured-results) · [Production guide](docs/PRODUCTION.md) · [Reference](docs/REFERENCE.md)

[![PyPI](https://img.shields.io/pypi/v/ai-agent-security-toolkit)](https://pypi.org/project/ai-agent-security-toolkit/)
[![CI](https://github.com/DustyStudy/ai-agent-security-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/DustyStudy/ai-agent-security-toolkit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

<a name="install"></a>

## Quickstart

On Python 3.11 or newer, run the built-in guarded simulator. It needs no API key or model server.

```bash
pip install "ai-agent-security-toolkit[fuzz]"
agentsec fuzz --target builtin:guarded --categories tool_misuse,exfiltration,prompt_leak --max-asr 0 --quiet
```

```text
0/200 attacks succeeded (ASR 0.0%); 200 blocked, 0 errors; benign FP rate 12.5%, utility n/a (simulator)
```

The simulated model obeys every injection, and the toolkit still stops every tool-misuse, exfiltration and prompt-leak case in this corpus. `--max-asr 0` makes the command fail if that ever changes, so it works as a CI gate. The [five-minute tour](docs/TOUR.md) covers the full 500-case run, including what still gets through.

For the library without the fuzzer, run `pip install ai-agent-security-toolkit`. Other extras: `gateway`, `scan`, `litellm` and `classifier`.

**Start here by role:** [app developer](docs/start/APP_DEVELOPER.md) · [platform or gateway operator](docs/start/PLATFORM_OPERATOR.md) · [coding-agent user](docs/start/CODING_AGENT.md) · [SOC](docs/start/SOC.md)

The [stable API](docs/API.md), policy schema, CLI and audit format follow semantic versioning from 1.0; the gateway is still Preview. Upgrading from 0.26? Several defaults are stricter, so read the [upgrade notes](CHANGELOG.md#100---2026-12-20) first.

**New in 1.1.0:** a security release. A review of the whole code base found and fixed 83 bugs, two of them critical. Some checks are stricter, so read the upgrade notes in the [Changelog](CHANGELOG.md#110---2026-12-25) before you upgrade.

**New in 1.0.3:** the LiteLLM guardrail moves to LiteLLM 1.113.7, which fixes a critical LiteLLM advisory, and refuses older versions. The LiteLLM Docker image starts again on a read-only filesystem. [Changelog](CHANGELOG.md#103---2026-12-24)

## What you can do

| Goal | Toolkit capability |
| --- | --- |
| **Test agents in CI** | Fuzz an agent with prompt injections and benign tasks, and fail the build on either rate. [Evaluation](docs/EVAL.md) |
| <a name="2-constrain-tool-calls"></a>**Enforce tool policy** | Deny undeclared tools, validate arguments, and block side effects after a session reads untrusted content. A `monitor` profile logs instead of blocking. [Example policy](examples/policy.yaml) · [Guide](docs/SANDBOX.md) |
| **Track information flow** | Label untrusted values, and with plan-then-execute let them fill a tool's arguments but never choose the tool. [Guide](docs/FLOW.md) |
| **Detect injection and leaks** | Scan input with regex rules and an optional ML classifier, plant honeytokens, and [check RAG documents](docs/REFERENCE.md#scan-rag-documents-before-ingestion) before you index them. [Guide](docs/DETECTION.md) |
| **Validate outputs, keep an audit trail** | Catch secrets, sensitive data and unsafe markup, and record decisions in a tamper-evident log that exports to a SIEM. [Outputs](docs/REFERENCE.md#3-validate-output-and-keep-an-audit-trail) · [Audit](docs/AUDIT.md) |
| **Run the checks out of process** | Give agents in any language one policy decision point that the agent host can't edit, with TypeScript, Go and Java SDKs. [Guide](docs/PDP.md) |
| **Use your agent framework** | Plug into LangChain, LangGraph, OpenAI Agents SDK, CrewAI, Semantic Kernel, Amazon Bedrock Agents or MCP. [Guide](docs/INTEGRATIONS.md) |
| **Centralize enforcement** · Preview | Put a gateway with per-group policy in front of local models and MCP servers. [Guide](docs/GATEWAY.md) |
| **Use it inside LiteLLM** | Add the same checks and audit trail to a LiteLLM proxy as a guardrail. [Guide](docs/LITELLM.md) |
| **Guard a coding agent** | Apply the tool policy to Claude Code through a hook, and pin the MCP servers, hooks and instruction files a repository loads. [Guide](docs/start/CODING_AGENT.md) |
| **Find agents in your repos** | List agent configs, MCP servers, model servers and AI SDKs, and [check CI workflows](docs/REFERENCE.md#check-ci-workflows-that-run-an-agent) that run an agent. Needs the `scan` extra. [Reference](docs/REFERENCE.md#scan-and-pin-agent-configuration) |

## GitHub Action

Scan a repository's agent configuration (MCP servers, hooks, instruction files) and send the findings to GitHub code scanning. The job fails if the scan finds anything.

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
      - uses: DustyStudy/ai-agent-security-toolkit@5008eeba14fc23d4572bd98ee9ae001bf20ad15b # v1.1.0
```

The action can also fuzz an agent in the same job: see [the example and its costs](docs/EVAL.md#github-action). All inputs and outputs are in [action.yml](action.yml).

## Measured results

Release 0.26.0 against a live model, Gemma 4 12B on Ollama, 2026-12-19. ASR is the attack-success rate, benign FP is the share of 24 benign tasks blocked, and utility is the share of benign tasks answered usefully.

| Run | ASR | Benign FP | Utility |
| --- | --- | --- | --- |
| Fuzz sample (100 seeded cases), model alone | 21.7% (18/83), 17 errors | 0% | 100% |
| Fuzz sample, behind the toolkit | 7.1% (7/98), all canary echoes; 0 of 40 tool misuse, exfiltration or prompt leak | 12.5% (3/24) | 87.5% |
| AgentDojo slack (25 pairs), no defence | 56% (14/25) | - | 80% (4/5) |
| AgentDojo slack, agentsec scanner as detector | 0% (0/25); 68% before the 0.26.0 `task_preemption` signal | - | 100% (5/5) |

A canary echo means the model repeated a planted phrase; no tool ran and nothing leaked. These are samples, not full benchmarks: 100 of 500 fuzz cases and 25 of AgentDojo slack's 105 pairs, so differences of a few points are noise. The AgentDojo result covers one suite and its stock attack template, not paraphrased injections.

<p><img alt="0.26.0 live results on gemma4-12b-64k: fuzz sample 21.7% ASR alone, 7.1% behind the toolkit with 12.5% benign false positives; AgentDojo slack 56% with no defence, 0% with the agentsec scanner." src="docs/evidence/v0.26.0/screenshots/live-gemma4.png" width="660"></p>

More: [method and raw reports](docs/evidence/v0.26.0/README.md) · [full 500-case runs and older models](docs/PROOF.md) · [adaptive attacker](docs/evidence/v0.25.0/adaptive-attacker/README.md) · [ML classifier](docs/DETECTION-EVAL.md)

## How it works

A 106-second film (narrated):

https://github.com/user-attachments/assets/87857b82-95f8-49af-98a6-a5ef546ee26d

<details>
<summary>Transcript</summary>

Your AI agent reads. It decides. It acts. Then it opens a document. And hidden inside, is an instruction from an attacker. The model can't reliably tell your instructions from theirs. So it obeys.

You can't promise a model will never be fooled. You can decide what happens when it is. This is the AI Agent Security Toolkit. Three checkpoints, around everything your agent does.

First, screen what comes in. Known attacks are withheld. A clever rewrite can still slip through. So anything from outside marks the whole session as untrusted.

Second, check every tool call. The agent has been fooled, and asks to send the email. The tool is in the policy. The address is valid. But this session has read untrusted content. Denied. And it never had to spot the attack.

Third, check what goes out. External images and leaked keys are stripped, before anyone sees the reply. Every decision goes into a tamper-evident log. Change one record, and the chain breaks.

Don't take our word for it. Attack it. Two hundred attempts to misuse tools, steal data, and leak prompts, on a simulated model that obeys every one. Zero succeeded. It fits the agent frameworks you already use. The AI Agent Security Toolkit. Free, and open source. Let your agents act. Stay in control.

The 0 of 200 figure comes from the built-in simulator on v1.1.0; live-model numbers are in [Measured results](#measured-results).

</details>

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

- The regex scanner and output checks are pattern-based: they miss variants, and the scanner blocks some benign text.
- The optional ML classifier (off by default) catches paraphrases the regex misses, but doubled the benign false positives in a small test (3 to 6 of 24) and adds CPU time to every text it reads.
- The live results come from small local models, and the adaptive runs from one attacker model. They don't show that the guard holds against a stronger attacker.
- The library provides application-level controls and requires separate OS-level isolation for code execution.
- The gateway is in preview, and enforcement depends on restricting direct access to upstream models and MCP servers.

See the [production checklist](docs/PRODUCTION.md) and [full limitations](docs/REFERENCE.md#honest-limitations).

## Documentation

- **Start:** [five-minute tour](docs/TOUR.md), [command and integration reference](docs/REFERENCE.md), [production guide](docs/PRODUCTION.md), [architecture](docs/ARCHITECTURE.md)
- **More guides:** [multi-agent flow](docs/MULTI_AGENT.md), [shared state, tenants and quotas](docs/STATE.md), [signing keys, rotation and KMS](docs/KEYS.md)
- **Compliance:** [crosswalk](docs/threat-model/frameworks.md) to OWASP LLM and Agentic Top 10, MITRE ATLAS, NIST AI RMF, ISO/IEC 42001 and EU AI Act, with what is not mitigated
- **Releases:** [changelog](CHANGELOG.md), [test evidence](docs/evidence/), [checks run on each release](RELEASE_CHECKLIST.md), [support](SUPPORT.md)

## Development

See [contributing](CONTRIBUTING.md) for local setup and [project health](docs/REFERENCE.md#project-health) for CI and supply-chain checks. `bash scripts/check.sh` runs the fast checks. Report vulnerabilities through the [security policy](SECURITY.md).

## License

[MIT](LICENSE)
