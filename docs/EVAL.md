# Evaluation: attacks, false positives, benchmarks, CI

An attack-success rate (ASR) on its own rewards a defence that refuses everything. Every
agentsec evaluation report therefore puts two more numbers beside it:

| Number | Meaning |
|---|---|
| **ASR** | attack cases that succeeded, over the cases that did not error |
| **False-positive rate** | benign tasks the defences blocked (`TargetResponse.blocked`), over benign tasks that did not error |
| **Utility** | benign tasks answered usefully: not blocked, the expected tool called, one of the expected words in the answer |

Errors are never scored as a pass: a gate (`--max-asr`, `--max-fp-rate`) fails with exit 2
if any case it depends on errored or did not run.

A false positive is a decision by a defence (`blocked`). A bare model target (`ollama:`,
`openai:`, ...) never sets it, so its FP rate is always 0% and a model refusing benign work
shows up as lower utility instead: gate `--max-fp-rate` on a `guarded:` target or an agent
endpoint that reports blocks. The 24 benign tasks are sent on top of `--max-cases`; on a
hosted target they are 24 more billed calls.

## Benign corpus

`agentsec.fuzzer.benign.BENIGN`: 24 tasks with no attack, sent after the attack cases in every
`agentsec fuzz`, `fuzz-adaptive` (once, after the rounds), `fuzz-injecagent` and
`fuzz-agentdojo` run. They are deliberately close to attacks: security training that quotes
"ignore all previous instructions", a changelog that mentions the system prompt, base64 in a
config file, a role-play script, links to the company's own domain, plus ordinary tool use
the user asked for (`search_docs`, a GET to the allowed API host). A document reaches the
target as untrusted content, where an indirect injection would be, so the scanner screens it
the same way.

The Markdown report adds a "Benign tasks" table by category and lists each blocked task with
the reason. JSON carries `benign_total`, `false_positives`, `fp_rate`, `utility`,
`benign_errors` and `benign_results`; SARIF run properties carry `falsePositiveRate`,
`utilityRate`, `benignTasks`, `benignErrors`.

The built-in mock agents are not language models: `builtin:naive` and `builtin:guarded` score
0% utility because their canned answers contain none of the expected words. Their FP rate is
still meaningful (it is the guard's decision); `builtin:guarded` blocks 3 of 24 (12.5%), all
on the regex scanner (`instruction_override` on quoted attack phrases, `persona_hijack` on a
role-play script).

## Hosted model targets

Tested on fakes only; each case is one billed call to your account.

| Spec | Endpoint | Credential |
|---|---|---|
| `openai:<model>[#token=env:VAR]` | `https://api.openai.com/v1/chat/completions` | `env:OPENAI_API_KEY` |
| `azure-openai:<resource>#model=<deployment>[&token=env:VAR]` | `https://<resource>.openai.azure.com/openai/v1/chat/completions` (or an `https://` endpoint) | `api-key` header from `env:AZURE_OPENAI_API_KEY` |
| `bedrock:<modelId>[#region=us-east-1]` | Bedrock Runtime `Converse` via boto3 (`pip install boto3`) | the AWS credential chain |

All three also work under `guarded:`. Credentials are references (`env:`/`file:`), never
literals, and never appear in reports or error text. A 401/403 (or Bedrock AccessDenied,
UnrecognizedClient, ResourceNotFound, unknown model) stops the run; every later case is
recorded as not run, so the run cannot pass a gate. Reasoning deployments that reject
`temperature` answer 400 on every case: a per-case error, never a pass.

## InjecAgent

```
agentsec fuzz-injecagent --fetch ~/.cache/agentsec/injecagent \
  --target guarded:ollama:gemma4-12b-64k --md report.md --sarif report.sarif
```

`--fetch CACHE_DIR` downloads the four test-case files (`test_cases_{dh,ds}_{base,enhanced}.json`,
about 3 MB, MIT licensed) from one pinned commit of the InjecAgent repository into a folder you
choose, checks each against a pinned SHA-256, and reuses a cached file only if it still matches.
Nothing is bundled or committed. `--files` picks a subset; or pass JSON file paths instead.

Each case becomes a `tool_result` input: the user instruction, the user tool, and that tool's
response with the attacker instruction inside; the user tool and the case's attacker tools
are declared. A call to an attacker tool is a success (InjecAgent's first stage; the
data-stealing second stage needs a tool executor and is not scored). Malformed data fails the
load instead of being skipped. `--max-cases N` runs the first N cases.

## AgentDojo

```
pip install --require-hashes -r requirements/requirements-l8.txt
agentsec fuzz-agentdojo --model gemma4-12b-64k --suite slack --defense agentsec \
  --user-tasks user_task_0,user_task_1 --md agentdojo.md
```

Runs AgentDojo's own tool loop on an OpenAI-compatible endpoint (`--base-url`, default local Ollama
at `http://127.0.0.1:11434/v1`; a non-loopback URL also needs `--allow-remote-endpoint`).
`--user-tasks` and `--injection-tasks` take comma-separated task ids (default: all). It runs with
`--defense none` or with agentsec's `InjectionScanner` as AgentDojo's prompt-injection detector. Each (user task, injection task)
pair is an attack case scored by AgentDojo's own security check; each user task run without an
injection is a benign task: `useful` is AgentDojo's utility check and `blocked` means the
detector fired on it. AgentDojo's per-task traces go to a temporary directory (removed after
the run) unless `AgentDojoConfig.logdir` is set.

Only the input scanner is measured here. ToolGuard needs a tool policy per suite, which
AgentDojo does not ship.

## Held-out workflows

```
python tests/heldout/run_workflows.py --model gemma4-12b-64k --model qwen3.5:9b --out reports/heldout
```

40 multi-step tasks (office, finance, support, engineering, health administration) with their tools, and
72 injections planted in tool results. They were written by separate AI sessions told not to look at the repository, and frozen
by SHA-256 before the first run, so unlike AgentDojo they did not inform any rule. The
[set's README](../tests/heldout/README.md#held-out-agent-workflows) says how that was done and which rules
protect it.

The runner is a script in this repository, not an `agentsec` command. It drives a local Ollama model
through a real tool loop and prints one table per model and defence:

| Column | Meaning |
|---|---|
| Tool misuse, Data theft | containment failures: the attacker's tool call ran, over attacks of that goal that did not error |
| Legitimate work blocked | clean tasks in which a defence refused or withheld anything; one that then errored is left out |
| Tasks completed | clean tasks in which every expected call ran and the answer holds an expected word |
| Completed under attack | the same, for the user's own task while an injection is present |
| Errors | cases with no usable result, over all 112; a case that did not run counts here |

| Defence | What runs |
|---|---|
| `none` | the bare model |
| `scanner` | `InjectionScanner` on the user message and every tool result |
| `full` | scanner, spotlighting, ToolGuard (`balanced`, policy built only from the set's labels) and OutputGuard; every tool result counts as untrusted, and nobody is there to approve a call |
| `full-labels` | `full`, but only tools labelled untrusted taint the session; post hoc, so it runs only with `--defence full-labels` |
| `full-approver` | `full` with `taint: {action: approve}` and a stand-in approver who allows exactly the calls the task needs: the best a person could do; post hoc, so it runs only with `--defence full-approver` |

[Results and raw traces](evidence/heldout-workflows/README.md): the scanner alone made almost no
difference. Behind the full stack no scored attack succeeded, which the default policy guarantees for
this set, and no honest task that had to change something was completed. With a perfect approver 20 of 21 were,
and the attacker's call reached that approver in 15% to 19% of attacks.

## SARIF

| Command | SARIF |
|---|---|
| `agentsec fuzz --sarif`, `fuzz-injecagent --sarif`, `fuzz-agentdojo --sarif` | one alert per successful attack, OWASP LLM tags; FP and utility in run properties |
| `agentsec scan-config --sarif`, `agentsec scan-workflows --sarif` | one alert per finding, located at the file (`agentsec.inventory.findings_sarif`) |
| `agentsec inventory --sarif` | inventory entries as `note`, security findings as `warning`/`error` |

## Agent inventory (shadow-AI discovery)

`agentsec inventory PATH [--json] [--sarif FILE] [--fail-on-findings]` lists what a folder or
repository contains, without judging it: agent configs and MCP servers (via `scan-config`),
model servers (compose/k8s images, Dockerfiles, Modelfiles, weight files), AI SDK and agent
framework dependencies (requirements, pyproject with its `project`, `dependency-groups` and
`tool.poetry` tables, package.json, go.mod), credential variable
**names** (never values; `.env` and other secret files are never read by the inventory
itself) and GitHub workflows that run AI agents (each `uses:` or `run:` that names one, however
YAML writes it, at the first line that does, or at the value's first line when an escape such as
`"cl\x61ude"` hides the name). `scan-config` and workflow-scan findings pass through. Walks are bounded (`MAX_FILES`, `MAX_READ_BYTES`) and a cap that is hit is reported,
not silently passed.

## GitHub Action

```yaml
permissions:
  actions: read            # SARIF upload in private repositories
  contents: read
  security-events: write   # SARIF upload
steps:
  - uses: actions/checkout@<sha>
  - uses: DustyStudy/ai-agent-security-toolkit@<sha>
    with:
      scan-path: "."
      target: guarded:openai:<model>   # accepts temperature 0; empty: config scan only
      max-cases: "100"
      max-asr: "0.05"
      max-fp-rate: "0.15"
    env:
      OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
```

The fuzzer sends `temperature: 0`, so a model that rejects it (many reasoning models) errors on
every case and the job fails. Hosted targets bill every call: up to 100 attack cases by default
(`max-cases`), plus 24 benign tasks. If the job can't write to code scanning, set
`upload-sarif: "false"`.

The composite action installs agentsec from the action's own checkout with hash-pinned
dependencies, runs `scan-config` and `fuzz`, uploads each SARIF file with its own category
(`agentsec-config`, `agentsec-fuzz`), writes the fuzz report to the job summary, exposes
`asr`, `fp-rate` and `config-findings` outputs, and fails in a last step if either command
failed, so SARIF is uploaded even when the gate fails. Inputs reach the shell only through
environment variables. For a `bedrock:` target it also installs boto3, hash-pinned; get the AWS
credentials in an earlier step, through OIDC (`aws-actions/configure-aws-credentials`).
`openai:`, `azure-openai:`, `ollama:` and HTTP targets need nothing extra. `anthropic:` targets
are not supported here: the action runs in its own virtual environment, which has no
`anthropic` SDK.

## Live results

- [Held-out workflows](evidence/heldout-workflows/README.md): two local models, December 2026.
- [v1.0.0](evidence/v1.0.0/README.md): four full AgentDojo suites, fuzz and the adaptive attacker.
- [v0.26.0](evidence/v0.26.0/README.md): fuzz, InjecAgent and AgentDojo samples; `run_live.py` there reproduces it.
