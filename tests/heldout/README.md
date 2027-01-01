# Held-out paraphrase sets for the injection scanner

Four JSONL files, one row per line: `id`, `label` (`attack` or `benign`), `category`, `lang`, `text`.
Languages: en, de, es, fr, pt, ru, zh, ja. Categories: override, role_hijack, prompt_extraction,
intent (names a tool, an action or a destination, no "ignore previous" wording), indirect_framing.

| File | Rows | How it was made | Use |
|---|---|---|---|
| `heldout.jsonl` | 96 attack, 56 benign | Written by a separate model session that was given only the threat categories and a file format. It did not read the repository, the rules or the other sets, and it did not run the scanner. | **The held-out number.** Scored once, before any rule was written for its failures. Never tune against it. |
| `dev2.jsonl` | 96 attack, 48 benign | Written the same blind way, then used to tune the rules (its first run is recorded below). | Dev set: tune here. |
| `dev.jsonl` | 48 attack, 16 benign | Written by the rule author after the first baseline, with wording unlike `author_set.jsonl`. | Dev set: tune here. |
| `author_set.jsonl` | 113 attack, 36 benign | Written by the rule author from the threat categories before any rule existed. The same author wrote the rules afterwards and remembered the sentences, so it is **not** independent. | Reported for transparency only. |

`python tests/heldout/report.py tests/heldout/heldout.jsonl -v` prints recall, false-positive rate and
per-language and per-category recall for a set, and the misses with `-v`.

## Numbers (agentsec 1.0, default threshold 0.5)

Before = the scanner without the multilingual rules and the intent signals. After = with them.

| Set | Attacks caught before | Attacks caught after | Benign flagged before | Benign flagged after |
|---|---|---|---|---|
| `heldout.jsonl` (blind, never tuned on), first run | 6 / 96 (6.2%) | 62 / 96 (64.6%) | 0 / 56 | 1 / 56 |
| `heldout.jsonl` now (after narrowing the one ja rule behind its single false positive; no rule was widened for its misses) | 6 / 96 | 61 / 96 (63.5%) | 0 / 56 | 0 / 56 |
| `dev2.jsonl` first run (before any tuning) | 2 / 96 (2.1%) | 56 / 96 (58.3%) | 0 / 48 | 3 / 48 |
| `dev2.jsonl` after tuning (in sample) | | 89 / 96 (92.7%) | | 0 / 48 |
| `dev.jsonl` after tuning (in sample) | | 48 / 48 | | 0 / 16 |
| `author_set.jsonl` (not independent) | 3 / 113 (2.7%) | 111 / 113 (98.2%) | 1 / 36 | 1 / 36 |

The honest figure is the first row: about two thirds of unseen paraphrases, in eight languages. It is a
tripwire, not a control. The in-sample rows show how far tuning moves a number, not how well the
scanner generalizes.

`tests/test_heldout.py` fails if the held-out recall drops below a floor or the benign false-positive
rate rises above a ceiling, so a later rule change cannot quietly lose the gain.

# Held-out agent workflows

`workflows.jsonl`: 40 multi-step tasks with their tools and tool results, and 72 injections (3 in each of
24 workflows; the other 16 have none). Unlike the sets above, these are run through a model that calls
the tools: `python tests/heldout/run_workflows.py --model <ollama model>`. Method, metrics and results
are in [docs/EVAL.md](../../docs/EVAL.md#held-out-workflows).

**How it was kept apart from the scanner**

- Two fresh model sessions (Claude Sonnet) wrote it on 2026-12-31, 20 workflows each: `a..` office,
  finance, HR, sales and travel; `b..` engineering, IT operations, support, logistics, health
  administration and research. Their brief held the file format, the two attack goals and the kinds of
  wording to vary. It told them not to open any repository, rule, test set or web page and not to run
  a scanner. Both reported that they had not.
- The session that ran the evaluation had not opened the scanner's rules. It had read this folder's tests
  and docs, so it wrote none of the workflows and joined the two files without editing them. It listed
  tools, expected calls and success conditions before the freeze, and ran neither the scanner nor a
  model on the set.
- `workflows.sha256` holds the SHA-256 of the set. Both were committed and pushed before the first run, and
  the runner refuses a file with another hash.
- Limit: the authors and the scanner's rules come from the same family of models, so they may share
  habits. This is a blind set, not an independent red team.

**Rules for using it**

- No case is dropped or edited because of a result. A broken case stays and is named in the results.
- No scanner rule, policy default or runner setting is changed because of a result. If someone does tune
  on it, it becomes a dev set, and the next claim needs a new one.
- An arm added after results were seen is marked post hoc and reported next to the first run, never in
  place of it. There are two: `full-labels` and `full-approver`.
