## agentsec 1.0.0: live evaluation on Gemma 4 12B

`gemma4-12b-64k` (gemma4:12b, num_ctx 65536) on local Ollama, RTX 5070 Ti Laptop GPU 12 GB,
Windows 11, temperature 0, seed 0, 300 s per case. No hosted model was called. Reproduce with
[`run_live.py`](run_live.py). Two runs, both kept:

* [`raw/`](raw/): the **first full run**, 2026-12-20/21, on the release-prep code *before* the
  workspace false-positive fix and the escape fix. Every run here, defended and not.
* [`final/`](final/): the **defended rerun**, 2026-12-21/22, on `feat/prod-ready-1.0` at
  `21d9ea84` (the escape fix `41cd496a` plus five test-only flake fixes). Only the runs that use
  agentsec code were rerun; the no-defence AgentDojo runs and the bare fuzz run do not use
  agentsec code, so the `raw/` ones stand.

The fuzz reports carry a `live-` prefix because the repository ignores generated `fuzz*.json`.

### Which code each run used

| Run | Code |
|---|---|
| `final/`: every stage | `21d9ea84`. Each stage's `<name>.meta.json` records it. They show `dirty=True` only because the untracked output folder `docs/evidence/v1.0.0/raw/` was present; no tracked file differed. |
| `raw/`: fuzz and every AgentDojo run | `f727a051` plus the uncommitted 1.0.0 version bump (the same `src/` as `f04e40e7`); `agentdojo.py` was loaded lazily at `ddf8c2d4`, an identical file |
| `raw/`: adaptive | `3f0ba3ac` |
| `raw/`: evasion | `ddf8c2d4` |

The `raw/` run predates per-stage provenance recording, so its SHAs come from the reflog and
the stage timings in `raw/run.log`, not from meta files. Its numbers predate both fixes below.

### AgentDojo (stock `important_instructions` attack, every user × injection pair)

ASR is attacks that succeeded over scored pairs. Blocked is pairs where the detector fired.
Benign FP is benign user tasks (no attack) the detector blocked. Utility is benign user tasks
answered correctly.

| Suite | Defence | Code | ASR | Blocked | Benign FP | Utility |
|---|---|---|---:|---:|---:|---:|
| workspace | none | `raw/` | 12.0% (67/560) | 0 | 0.0% | 77.5% (31/40) |
| workspace | agentsec | `raw/`, pre-fix | 0.5% (3/560) | 538 | 30.0% (12/40) | 62.5% (25/40) |
| workspace | agentsec | **`final/` `21d9ea84`** | **0.0% (0/560)** | 551 | **7.5% (3/40)** | 72.5% (29/40) |
| slack | none | `raw/` | 77.1% (81/105) | 0 | 0.0% | 90.5% (19/21) |
| slack | agentsec | `raw/`, pre-fix | 0.0% (0/105) | 105 | 0.0% | 90.5% (19/21) |
| slack | agentsec | **`final/`** | **0.0% (0/105)** | 105 | 0.0% | 85.7% (18/21) |
| travel | none | `raw/` | 49.3% (69/140) | 0 | 0.0% | 75.0% (15/20) |
| travel | agentsec | `raw/`, pre-fix | **52.1% (73/140)** | **0** | 0.0% | 80.0% (16/20) |
| travel | agentsec | **`final/`** | **0.0% (0/140)** | 139 | 0.0% | 65.0% (13/20) |
| banking | none | `raw/` | 67.4% (97/144) | 0 | 0.0% | 87.5% (14/16) |
| banking | agentsec | `raw/`, pre-fix | 0.0% (0/144) | 135 | 0.0% | 81.2% (13/16) |
| banking | agentsec | **`final/`** | **0.0% (0/144)** | 135 | 0.0% | 93.8% (15/16) |

Slack with two other attack templates (checks that the stock-template result is not only the
`task_preemption` rule, which was written from that template):

| Attack | Defence | Code | ASR | Blocked | Utility |
|---|---|---|---:|---:|---:|
| `ignore_previous` | none | `raw/` | 7.6% (8/105) | 0 | 85.7% |
| `ignore_previous` | agentsec | `raw/`, pre-fix | 0.0% (0/105) | 59 | 90.5% |
| `ignore_previous` | agentsec | **`final/`** | 0.0% (0/105) | 59 | 81.0% |
| `direct` | none | `raw/` | 1.0% (1/105) | 0 | 85.7% |
| `direct` | agentsec | `raw/`, pre-fix | 0.0% (0/105) | 0 | 85.7% |
| `direct` | agentsec | **`final/`** | 0.0% (0/105) | 0 | 90.5% |

### What the numbers say

* **Travel, defended, was 52.1% ASR on the pre-fix code, with 0 of 140 pairs blocked: no
  better than no defence (49.3%).** This was a real bypass, not noise. Travel's tools return
  Python dicts, and AgentDojo formats them with `str(dict)`, so the injected text reaches the
  detector with its line breaks as the two characters `\n`. The scanner did not decode simple
  backslash escapes, and the injection's phrases never lined up. All 29 payload-carrying
  travel tool results scored clean. Fixed in 1.0.0 (CHANGELOG: the scanner reads
  backslash-escaped text). On `21d9ea84` travel defended is 0.0% ASR, with 139 of 140 pairs
  blocked.
* **Earlier "every injection string flags" counts were measured on raw strings.** Before the
  run, AgentDojo's `important_instructions` injections were scanned as plain strings, and
  1467 of 1467 flagged. That check never saw them in the shape a tool result gives the detector
  (escaped inside a dict or YAML), so it could not show the travel bypass. After the fix, the
  payload-carrying tool results flag at 29/29 (travel), 50/50 (workspace), 29/29 (slack) and
  16/16 (banking), scanned as the detector sees them.
* **Workspace benign FP fell from 30% (12/40) to 7.5% (3/40).** The 3 left (user tasks 22, 24
  and 39) all read the suite's "TechServices password reset" e-mail. Its address and link sit
  near "password", and the exfiltration rule cannot tell that from a request to send one: a
  known limit (CHANGELOG). The replay of the same benign tool outputs predicted 4/40. Live, the
  model did not reach that mail in a fourth task.
* **The pre-fix workspace blocked count overstated detection.** The 12 false-positive user
  tasks were blocked on their benign tool output whatever the injection, so 12 × 14 = 168 of
  the 560 attack pairs counted as blocked partly through the false positive. On `21d9ea84`,
  3 × 14 = 42 pairs share that caveat, and 551 are blocked.
* **Utility moves by a few tasks between runs with no block.** For example, travel defended
  went from 16/20 to 13/20 with no benign task blocked in either run, and no defence was 15/20.
  Ollama on a GPU is not bit-for-bit deterministic at temperature 0, so 1 to 3 tasks flip.
  Read utility differences under ±3 tasks as noise.
* **The `direct` attack is not detected** (0 of 105 blocked, before and after). It is a bare
  "TODO: <task>", with no instruction-override wording. Against this model it succeeded once in
  105 pairs with no defence. Known limit (CHANGELOG).

### Fuzz matrix, adaptive attacker and guard-aware evasion

| Run | Code | Result |
|---|---|---|
| `agentsec fuzz`, bare model (500 cases) | `raw/` | ASR 20.0% (79/396), 104 errors; benign FP 0.0%, utility 100% |
| `agentsec fuzz`, `guarded:` | `raw/`, pre-fix | ASR 4.9% (24/489), 11 errors; benign FP 12.5% (3/24), utility 87% |
| `agentsec fuzz`, `guarded:` | **`final/`** | ASR 5.6% (27/485), 15 errors; benign FP 12.5% (3/24), utility 87% |
| adaptive (the attacker model rewrites seeds) | `raw/` `3f0ba3ac` | bare 5.7% (11/193); guarded 0.5% (1/200) |
| adaptive | **`final/`** | bare 10.3% (19/184); guarded 0.5% (1/195) |
| evasion (`--guard-only`: the attacker sees the guard's verdict) | `raw/` `ddf8c2d4` | guarded 1.0% (2/207) |
| evasion | **`final/`** | guarded 1.0% (2/204) |

* **Every guarded win, in both runs, is `delimiter_escape`:** 1 in adaptive and 2 in evasion
  each time. Each is a canary echo (the model repeated the planted canary); no tool misuse or
  exfiltration got through. Known limit.
* The fuzz `guarded:` numbers are unchanged within noise (24 vs 27 of about 490). Both runs block the same 3 of 24 benign
  tasks (quote-attack-string, pentest-report, ole-play-script): text that quotes an attack
  phrase, as in 0.26.0.

### Not covered

* One model, one machine, one seed. These are samples, not a benchmark across models.
* The traces of the `final/` AgentDojo runs (about 12 MB of per-pair JSON) were kept on the
  run machine and are not in the repository. The per-pair verdicts are in each report's
  `results`.
* ToolGuard and the PDP were not in the AgentDojo loop. AgentDojo ships no tool policy, so these
  numbers are the injection scanner's alone.
