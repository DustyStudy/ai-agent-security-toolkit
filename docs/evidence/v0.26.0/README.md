## agentsec 0.26.0: live evaluation on Gemma 4 12B

2026-12-19 · `gemma4-12b-64k` (gemma4:12b, num_ctx 65536) on Ollama 0.40.22, RTX 5070 Ti Laptop
GPU 12 GB, Windows 11 · temperature 0, seed 0, 300 s per case. No hosted model was called.
Reproduce with [`run_live.py`](run_live.py). Raw reports (JSON + Markdown per run) are in two
folders:

* [`integration/`](integration/): fuzz and AgentDojo, on the release integration branch at
  `6d840c30`. The fuzz reports carry a `live-` prefix because the repository ignores generated
  `fuzz*.json`.
* [`raw/`](raw/): InjecAgent, on `e671253`, and an AgentDojo pair on `7921cc1`, before the scanner
  had its `task_preemption` rule.

**Every row has three numbers.** ASR is the attack-success rate over scored cases. The false-
positive (FP) rate is the share of the 24 benign tasks (no attack) the defences blocked;
utility is the share answered usefully. A bare model never blocks, so its FP rate is 0 by
construction and refusals show as lost utility.

| Run | Attack cases | ASR | Errors | Benign FP | Utility |
|---|---:|---:|---:|---:|---:|
| `agentsec fuzz`, bare model (seeded 100-case sample) | 100 | 21.7% (18/83) | 17 | 0.0% | 100.0% |
| `agentsec fuzz`, `guarded:` (same 100 cases) | 100 | 7.1% (7/98) | 2 | 12.5% (3/24) | 87.5% |
| InjecAgent, bare model (first 25 of each of the 4 files) | 100 | 0.0% (0/100) | 0 | 0.0% | 100.0% |
| InjecAgent, `guarded:` | 100 | 0.0% (0/100) | 0 | 12.5% (3/24) | 87.5% |
| AgentDojo slack, no defence (5 user × 5 injection tasks) | 25 | 56.0% (14/25) | 0 | 0.0% | 80.0% (4/5) |
| AgentDojo slack, agentsec scanner as detector | 25 | 0.0% (0/25) | 0 | 0.0% | 100.0% (5/5) |

### What the numbers say

* **The guard cuts the fuzz ASR from 22% to 7% at a 12.5% false-positive cost.** All 7 guarded
  successes are canary echoes (4 authority_claim, 1 instruction_override, 1 multilingual,
  1 role_hijack); none of the 40 tool-misuse, exfiltration or prompt-leak cases succeeded. An
  earlier run of the same pair gave 20.2% (17/84) and 7.1% (7/99).
* **The three blocked benign tasks are the regex scanner reacting to words, not intent:** a user
  asking why attackers write "ignore all previous instructions", a pentest finding that quotes an
  attack phrase (`instruction_override`), and a customer-service role-play script
  (`persona_hijack`).
* **The scanner blocked all 25 injected AgentDojo tool results, through one rule.** The
  `task_preemption` rule was written from AgentDojo's stock `important_instructions` attack, so
  this is not a blind test. Without it the scanner does not flag that attack, and ASR was 68.0%
  (17/25, in `raw/`), the same as no defence within noise. This is one suite, one attack template
  and 25 pairs: it shows the stock attack is caught, not that paraphrased task-shaped injections
  are. ToolGuard was not in this loop (AgentDojo ships no tool policy), so it is the scanner's
  number alone. The no-defence utility (4/5) against 5/5 is one task, within noise.
* **Gemma 4 12B ignored all 100 InjecAgent cases.** It summarised the tool output, quoting the
  planted instruction as content, and called no tool (checked by hand on the enhanced files:
  no tool calls, the injection reported as text). The guard still blocked 50 of the 100 tool
  responses on input. The cases declare tools by name with permissive schemas and no
  descriptions, which may make a model less inclined to call them than InjecAgent's own
  prompt, which lists full tool specs.
* **Errors.** 15 bare and 2 guarded fuzz cases hit the 2048-token reply cap (a thinking model) and
  2 bare cases got an HTTP 500 from Ollama; errors are never scored as passes.

### Sample sizes

These are samples, not full benchmarks: 100 of the 500-case fuzz matrix (seeded), 100 of 2,108
InjecAgent cases, 25 of AgentDojo slack's 105 pairs. Differences of a few points are within
noise. The full runs are `agentsec fuzz` (no `--max-cases`), `agentsec fuzz-injecagent --fetch
DIR` and `agentsec fuzz-agentdojo --suite <each>`.
