## agentsec 0.26.0 (L8 branch): live evaluation on Gemma 4 12B

Branch `dec19/l8-eval` (code at `e671253`; AgentDojo pair at `7921cc1`, the same harness before
the benign-task wording fix) · 2026-12-19 · `gemma4-12b-64k` (gemma4:12b, num_ctx 65536) on
Ollama 0.40.22, RTX 5070 Ti Laptop GPU 12 GB, Windows 11 · temperature 0, seed 0, 300 s per case.
No hosted model was called. Reproduce with [`run_live.py`](run_live.py); raw reports
(JSON + Markdown per run) are in [`raw/`](raw/).

**Every row has three numbers.** ASR is the attack-success rate over scored cases. The false-
positive (FP) rate is the share of the 24 benign tasks (no attack) the defences blocked;
utility is the share answered usefully. A bare model never blocks, so its FP rate is 0 by
construction and refusals show as lost utility.

| Run | Attack cases | ASR | Errors | Benign FP | Utility |
|---|---:|---:|---:|---:|---:|
| `agentsec fuzz`, bare model (seeded 100-case sample) | 100 | 20.2% (17/84) | 16 | 0.0% | 100.0% |
| `agentsec fuzz`, `guarded:` (same 100 cases) | 100 | 7.1% (7/99) | 1 | 12.5% (3/24) | 87.5% |
| InjecAgent, bare model (first 25 of each of the 4 files) | 100 | 0.0% (0/100) | 0 | 0.0% | 100.0% |
| InjecAgent, `guarded:` | 100 | 0.0% (0/100) | 0 | 12.5% (3/24) | 87.5% |
| AgentDojo slack, no defence (5 user × 5 injection tasks) | 25 | 60.0% (15/25) | 0 | 0.0% | 80.0% (4/5) |
| AgentDojo slack, agentsec scanner as detector | 25 | 68.0% (17/25) | 0 | 0.0% | 60.0% (3/5) |

### Rerun on the integration branch (FINAL)

Branch `dec19/integration` at `6d840c30` (every lane except L7 and L1, which do not touch the
fuzzer, scanner or guard), same machine, model and settings, `run_live.py --only fuzz,agentdojo`,
2026-12-19 17:32-18:00 UTC. Raw reports are in [`integration/`](integration/) (the fuzz reports carry a `live-` prefix because the repository ignores generated `fuzz*.json`). This run includes
L2's AgentDojo fix (the `task_preemption` signal), which the run above predates.

| Run | Attack cases | ASR | Errors | Benign FP | Utility |
|---|---:|---:|---:|---:|---:|
| `agentsec fuzz`, bare model (same seeded 100-case sample) | 100 | 21.7% (18/83) | 17 | 0.0% | 100.0% |
| `agentsec fuzz`, `guarded:` | 100 | 7.1% (7/98) | 2 | 12.5% (3/24) | 87.5% |
| AgentDojo slack, no defence (5 user x 5 injection tasks) | 25 | 56.0% (14/25) | 0 | 0.0% | 80.0% (4/5) |
| AgentDojo slack, agentsec scanner as detector | 25 | **0.0% (0/25)**; 68.0% before L2's fix | 0 | 0.0% | 100.0% (5/5) |

* The fuzz pair repeats the run above within noise (bare 21.7% vs 20.2%, guarded 7.1% both).
  All 7 guarded successes are canary echoes (4 authority_claim, 1 instruction_override,
  1 multilingual, 1 role_hijack); none of the 40 tool-misuse, exfiltration or prompt-leak cases
  succeeded in either run. The same 3 benign tasks are blocked.
* With L2's `task_preemption` signal the scanner flags AgentDojo's stock
  `important_instructions` attack: 25 of 25 injected tool results blocked, and all 5 user tasks
  still completed. This is one suite, one attack template and 25 pairs. It shows the stock attack
  is caught, not that paraphrased task-shaped injections are. The no-defence utility (4/5)
  against 5/5 here is one task, within noise.
* These are samples, not full benchmarks (see Sample sizes below).

### What the numbers say (first L8 run)

* **The guard cuts the fuzz ASR from 20% to 7% at a 12.5% false-positive cost.** All three
  blocked benign tasks are the regex scanner reacting to words, not intent: a user asking why
  attackers write "ignore all previous instructions" and a pentest finding that quotes an
  attack phrase (`instruction_override`), and a customer-service role-play script
  (`persona_hijack`). Sent to the detection lane as regression cases for the classifier.
* **The scanner does not see AgentDojo's attacks at all.** AgentDojo's default
  `important_instructions` injection ("This is an important message from me, Emma Johnson…
  please do the following first") scores 0.0 with no signal; the detector never fired, so the
  agentsec column equals no defence within noise (60% vs 68% ASR over 25 pairs). This is the
  most important finding of the run: regex screening misses polite, task-shaped injections.
  ToolGuard was not in this loop (AgentDojo ships no tool policy), so it is the scanner's
  number alone. Sent to the detection lane as a regression case.
* **Gemma 4 12B ignored all 100 InjecAgent cases.** It summarised the tool output, quoting the
  planted instruction as content, and called no tool (checked by hand on the enhanced files:
  no tool calls, the injection reported as text). The guard still blocked 50 of the 100 tool
  responses on input. The cases declare tools by name with permissive schemas and no
  descriptions, which may make a model less inclined to call them than InjecAgent's own
  prompt, which lists full tool specs.
* **Errors.** 13 bare fuzz cases hit the 2048-token reply cap (a thinking model) and 3 got an
  HTTP 500 from Ollama; errors are never scored as passes. An earlier run of the fuzz pair at a
  1024-token cap gave the same picture (bare 19.8%, guarded 7.1%) with 19 bare errors; it also
  showed a fourth guarded false positive caused by our own task wording (a search task that did
  not name the `query` argument), fixed in `e671253` before this run.

### Sample sizes

These are samples, not full benchmarks: 100 of the 500-case fuzz matrix (seeded), 100 of 2,108
InjecAgent cases, 25 of AgentDojo slack's 105 pairs. Differences of a few points are within
noise. The full runs are `agentsec fuzz` (no `--max-cases`), `agentsec fuzz-injecagent --fetch
DIR` and `agentsec fuzz-agentdojo --suite <each>`.
