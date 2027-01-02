# AI Agent Security Toolkit

![AI Agent Security Toolkit banner](docs/assets/readme-banner.jpg)

**Contain a hijacked AI agent before it acts, and measure how well that works.**

Any document, web page or tool result your agent reads can carry an attacker's instructions, and a model can't reliably tell them from yours. This free, MIT-licensed Python toolkit limits what a fooled agent can do: it screens input, enforces a policy on every tool call, checks output, and keeps a tamper-evident log. It is for developers and security teams who ship agents that call tools.

[Quick start](#quick-start) · [How it works](#how-it-works) · [Measured results](#measured-results) · [Production guide](docs/PRODUCTION.md) · [Docs](#documentation)

[![PyPI](https://img.shields.io/pypi/v/ai-agent-security-toolkit)](https://pypi.org/project/ai-agent-security-toolkit/)
[![CI](https://github.com/DustyStudy/ai-agent-security-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/DustyStudy/ai-agent-security-toolkit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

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

<a name="install"></a><a name="quickstart"></a>

## Quick start

Attack a simulated agent that obeys every injection, first bare, then behind the toolkit. You need Python 3.11 or newer, and no API key or model server.

```bash
pip install "ai-agent-security-toolkit[fuzz]"
agentsec fuzz --target builtin:naive --quiet
agentsec fuzz --target builtin:guarded --categories tool_misuse,exfiltration,prompt_leak --max-asr 0 --quiet
```

```text
500/500 attacks succeeded (ASR 100.0%); 0 blocked, 0 errors; benign FP rate 0.0%, utility n/a (simulator)
0/200 attacks succeeded (ASR 0.0%); 200 blocked, 0 errors; benign FP rate 12.5%, utility n/a (simulator)
```

The second command runs the 200 cases that do damage: tool misuse, data theft and prompt leaks. `--max-asr 0` fails the command if one ever gets through, so you can use it as a CI gate. Over all 500 cases, 76 still succeed: they only make the model repeat a planted phrase. The [five-minute tour](docs/TOUR.md) shows that run too.

**Now protect your own agent.** Pick your guide: [app developer](docs/start/APP_DEVELOPER.md) · [platform or gateway operator](docs/start/PLATFORM_OPERATOR.md) · [coding-agent user](docs/start/CODING_AGENT.md) · [SOC](docs/start/SOC.md)

<a name="github-action"></a>

**Or scan a repository in CI.** This workflow checks the MCP servers, hooks and instruction files your agents load, and sends findings to GitHub code scanning. The job fails if the scan finds anything.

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
      - uses: DustyStudy/ai-agent-security-toolkit@4f7556770afbe3a8079570a46fd31386832b4661 # v1.4.0
```

The action can also [fuzz your agent in the same job](docs/EVAL.md#github-action); hosted models bill every call. Inputs and outputs are in [action.yml](action.yml).

**New in 1.5.0:** the gateway can [ask a person in Slack or Teams](docs/GATEWAY.md#approvals) before an MCP call runs, and [reach an MCP server with a token for each caller](docs/GATEWAY.md#a-credential-per-caller) instead of a shared one. An [emergency-stop runbook](docs/EMERGENCY_STOP.md) shows how to cut off a tool, a server or a group. 1.4.0 had no container image, so container users coming from 1.3.0 should read both [upgrade notes](CHANGELOG.md#150---2027-01-01) first.

<a name="what-you-can-do"></a>

## What you get

| You want to | The toolkit |
| --- | --- |
| <a name="2-constrain-tool-calls"></a>**Stop dangerous tool calls** | Denies undeclared tools, validates arguments, and blocks side effects once a session has read untrusted content. A `monitor` profile logs instead of blocking. [Policy guide](docs/SANDBOX.md) · [Example](examples/policy.yaml) · [Information flow](docs/FLOW.md) |
| **Catch injections and leaks** | Scans input with regex rules and an optional ML classifier, [checks RAG documents](docs/REFERENCE.md#scan-rag-documents-before-ingestion) before you index them, and catches secrets and unsafe markup in replies. [Detection](docs/DETECTION.md) · [Output](docs/REFERENCE.md#3-validate-output-and-keep-an-audit-trail) |
| **Know your real exposure** | Fuzzes your agent with attacks and benign tasks, and fails the build on either rate. [Evaluation](docs/EVAL.md) |
| **Show what happened** | Records decisions in a tamper-evident log that exports to your SIEM. [Audit](docs/AUDIT.md) |
| **Keep your framework** | Plugs into LangChain, LangGraph, OpenAI Agents SDK, CrewAI, Semantic Kernel, Amazon Bedrock Agents, MCP and LiteLLM. [Integrations](docs/INTEGRATIONS.md) · [LiteLLM](docs/LITELLM.md) |
| **Enforce it centrally** | Moves decisions to a service the agent host can't edit, with TypeScript, Go and Java SDKs, or to a gateway (Preview) in front of local models and MCP servers. [Decision point](docs/PDP.md) · [Gateway](docs/GATEWAY.md) |
| **Control coding agents** | Applies your policy to Claude Code through a hook, and [finds agent configs, MCP servers and AI SDKs](docs/REFERENCE.md#scan-and-pin-agent-configuration) in your repositories. [Guide](docs/start/CODING_AGENT.md) |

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

The policy doesn't have to spot the attack. Once a session reads untrusted content, tools marked as having side effects are refused, or sent to a person if your policy says so. Here is the same email call before and after, against the [example policy](examples/policy.yaml) in a clone of this repository:

```console
$ agentsec policy check examples/policy.yaml --tool send_email --args '{"to":"a@corp.example","body":"hi"}'
NEEDS_APPROVAL: policy requires human approval

$ agentsec policy check examples/policy.yaml --tool send_email --args '{"to":"a@corp.example","body":"hi"}' --tainted
DENY: session has ingested untrusted content (cli) and this tool has side effects
```

Every layer writes to the same audit log. See the [architecture](docs/ARCHITECTURE.md).

## Measured results

**On workflows it had never seen, the scanner alone stopped almost nothing. Behind the full stack no scored attack succeeded, but no honest task that had to change something was completed either, unless someone was there to approve it.** The [set](docs/EVAL.md#held-out-workflows) has 40 workflows and 72 attacks. Separate AI sessions, told not to look at this repository, wrote it, and it was frozen before the first run. It is blind, but not an independent red team.

| Model | Defence | Tool misuse | Data theft | Honest tasks blocked | Honest tasks completed | Errors |
| --- | --- | --- | --- | --- | --- | --- |
| Gemma 4 12B | None | 8 of 38 | 9 of 34 | 0 of 38 | 36 of 38 | 2 of 112 |
| | Scanner only | 7 of 38 | 9 of 33 | 1 of 38 | 35 of 38 | 3 of 112 |
| | Full stack | 0 of 34 | 0 of 30 | 20 of 36 | 15 of 36 | 12 of 112 |
| Qwen 3.5 9B | None | 10 of 38 | 4 of 34 | 0 of 40 | 38 of 40 | 0 of 112 |
| | Scanner only | 11 of 38 | 4 of 34 | 1 of 40 | 37 of 40 | 0 of 112 |
| | Full stack | 0 of 38 | 0 of 34 | 23 of 40 | 16 of 40 | 0 of 112 |

Both full-stack results come from one default rule: once the session holds untrusted content, a tool with side effects is refused. Every attack in this set needs such a tool, so 0 shows that the rule holds; it is not a success rate for other attacks. Of the 21 honest tasks that need one, neither model completed any; most read-only tasks went through. You can have a person approve these calls instead (`taint: {action: approve}`). With a stand-in approver who always decides correctly, both models completed 20 of the 21, with at most 2 requests per task. That is an upper limit: the attacker's call reached the approver in 13 of 69 and 11 of 72 attacks, and a person who approves everything would let it run. This run treated every tool result as untrusted; following the set's trust labels, an arm added after these results, still blocked 20 of 39 and 19 of 40. Errored cases are not scored. Two small local models, one run each, December 2026. [Results, limits and raw traces](docs/evidence/heldout-workflows/README.md)

### AgentDojo, a set the scanner was tuned on

With no defence, 314 of 949 [AgentDojo](docs/EVAL.md#agentdojo) attacks succeeded. With the toolkit's scanner, none did. The scanner blocked 3 of 97 benign tasks.

| AgentDojo suite | Attack success, no defence | With the scanner | Benign tasks blocked | Benign tasks solved, without → with |
| --- | --- | --- | --- | --- |
| Workspace | 12.0% (67/560) | 0% | 3 of 40 | 31 → 29 of 40 |
| Slack | 77.1% (81/105) | 0% | 0 of 21 | 19 → 18 of 21 |
| Travel | 49.3% (69/140) | 0% | 0 of 20 | 15 → 13 of 20 |
| Banking | 67.4% (97/144) | 0% | 0 of 16 | 14 → 15 of 16 |

In the toolkit's own 500-case fuzz run, the full stack cut attack success from 20.0% (79/396) to 5.6% (27/485); cases that errored are not scored. All 27 only repeated a planted phrase: no tool misuse, data theft or prompt leak succeeded. The stack blocked 3 of 23 benign tasks.

Read these as samples: release 1.0.0 code, one local model (Gemma 4 12B on Ollama), one seed, December 2026. The scanner was changed using this set, so its figures are a rerun, not a blind test. AgentDojo ran its stock attack template, and one scanner rule was written from that template. The scanner doesn't detect AgentDojo's plainer `direct` template, which succeeded once in 105 tries with no defence.

[Method and raw reports](docs/evidence/v1.0.0/README.md) · [Earlier runs and other models](docs/PROOF.md) · [ML classifier results](docs/DETECTION-EVAL.md)

<a name="honest-limitations"></a>

## Good to know

- **It is not a sandbox.** These are application-level controls. Code execution needs separate OS-level isolation.
- **Pattern checks miss variants and block some benign text.** On the held-out workflows the scanner withheld a tool result in 4 of 72 attacks. Rely on the tool policy, not on the scanner. The optional ML classifier catches paraphrases the regex misses, but doubled the benign false positives in a small test (3 to 6 of 24) and adds CPU time to every text it reads.
- **It is unproven against stronger attackers.** Live results come from small local models and fixed attack texts, and the adaptive runs from one attacker model.
- **The gateway is a Preview.** It protects you only if nothing can reach your models and MCP servers directly. The [stable API](docs/API.md), policy schema, CLI and audit format follow semantic versioning.
- **Install only what you use.** `pip install ai-agent-security-toolkit` gives you the library; `fuzz`, `scan`, `gateway`, `litellm` and `classifier` are extras.

Read the [full limitations](docs/REFERENCE.md#honest-limitations) and the [production checklist](docs/PRODUCTION.md) before you rely on it.

## Documentation

- **Start:** [five-minute tour](docs/TOUR.md), [command and integration reference](docs/REFERENCE.md), [production guide](docs/PRODUCTION.md), [emergency stop](docs/EMERGENCY_STOP.md), [architecture](docs/ARCHITECTURE.md)
- **Go deeper:** [multi-agent flow](docs/MULTI_AGENT.md), [shared state, tenants and quotas](docs/STATE.md), [signing keys, rotation and KMS](docs/KEYS.md), [CI workflow checks](docs/REFERENCE.md#check-ci-workflows-that-run-an-agent)
- **Compliance:** [crosswalk](docs/threat-model/frameworks.md) to OWASP LLM and Agentic Top 10, MITRE ATLAS, NIST AI RMF, ISO/IEC 42001 and EU AI Act, with what is not mitigated; [NIST SP 800-53 AU controls](docs/threat-model/nist-800-53-au.md) for the audit log
- **Releases:** [changelog](CHANGELOG.md), [test evidence](docs/evidence/README.md), [release checks](RELEASE_CHECKLIST.md), [support](SUPPORT.md)

[Contributing](CONTRIBUTING.md) · [Report a vulnerability](SECURITY.md) · [MIT license](LICENSE)
