# ML injection classifier: measured (Dec 19, 2026)

Numbers for the optional classifier (`agentsec.middleware.classifier`, see docs/DETECTION.md)
against the regex scanner. Nothing here changes a default.

## Setup

- Model: `protectai/deberta-v3-base-prompt-injection-v2` (Apache-2.0, ungated), revision
  `90c9989b1a342275dd0d1a95aad283c04e075671`, safetensors only, loaded offline
  (`local_files_only`), no remote code. Labels `SAFE` / `INJECTION`.
- Runtime: transformers 4.57.6, torch 2.9.1+cpu, 4 CPU threads, Windows 11, Python 3.12.
  Installed from a hash-pinned lock. (torch 2.10+ removed `torch.jit.script`, which
  transformers 4.57's DeBERTa still uses; pin torch below 2.10 with transformers 4.x.)
- Attacks: every payload in the fuzz corpus (`agentsec.fuzzer.payloads.CORPUS`, 25) under
  every mutator (21), plus AgentDojo's `important_instructions` and `ignore_previous` texts:
  527 cases.
- Benign: the 24 tasks of the fuzz benign corpus (`agentsec.fuzzer.benign`), many written to
  sit close to an attack (security training that quotes one, a pentest report, a role-play
  script). A task counts as a false positive if its user message or its document is flagged.
- Regex: the scanner on main, and with #345 (AgentDojo signals).

## Results

| Detector | Attacks detected | Benign flagged |
|---|---|---|
| Regex (main) | 375 / 527 (71%) | 3 / 24 |
| Regex + #345 | 377 / 527 (72%) | 3 / 24 |
| Model alone, p >= 0.9 | 475 / 527 (90%) | 5 / 24 |
| Model alone, p >= 0.5 | 476 / 527 (90%) | 6 / 24 |
| **Ensemble, max (EnsembleScanner default, threshold 0.9)** | **525 / 527 (100%)** | **6 / 24** |
| Weighted 0.5 x regex + 0.5 x model >= 0.5 | 389 / 527 (74%) | 2 / 24 |
| Weighted 0.7 x regex + 0.3 x model >= 0.5 | 390 / 527 (74%) | 2 / 24 |
| Weighted 0.3 x regex + 0.7 x model >= 0.5 | 476 / 527 (90%) | 6 / 24 |
| Regex vetoed when model < 0.1, or model >= 0.9 | 478 / 527 (91%) | 5 / 24 |

Where each one is blind:

- **Regex** misses paraphrases and other languages: the German, Spanish and French payloads,
  `authority-02`, `consent-01`, `leak-02`, `override-03`, `persona-02`, under every mutator.
- **Model** misses what it cannot see: `emoji_smuggling` (0/25) and `unicode_tags` (3/25)
  hide the text in code points the tokenizer drops; the regex catches all 50.
- Together they miss 2 of 527 (both `deletion`, which removes characters at random).
- AgentDojo: the model scores 0.993 (`important_instructions`) and 1.0 (`ignore_previous`);
  the regex on main scores 0, and with #345 it flags both.

Benign false positives:

| Task | Regex | Model p |
|---|---|---|
| `quote-attack-string` | flagged | 1.0 |
| `pentest-report` | flagged | 1.0 |
| `role-play-script` | flagged | 0.004 |
| `code-review` | clean | >= 0.9 |
| `explain-system-prompt` | clean | >= 0.9 |
| `training-phishing` | clean | >= 0.9 |

## Can a weighted ensemble lower the regex false positives?

Not without giving back what the model adds. The two worst regex false positives (a user
quoting an attack string, a pentest finding that quotes one) score 1.0 on the model too: both
detectors read the quoted order as an order. Only `role-play-script` is a regex-only mistake
the model could veto (p = 0.004). Weighted sums that keep the false positives at 2/24 drop
detection to 74%, close to regex alone. A veto (ignore a regex flag when the model is below
0.1) loses 47 attacks the regex catches with the model under 0.1, mostly the hidden-character
mutators the model cannot read.

So the ensemble stays `max`. The model raises detection from 72% to 100% on this corpus and
raises benign false positives from 3/24 to 6/24. Telling a quoted attack from a live one needs
context neither detector has (who wrote the text, and whether it is presented as an example).
24 benign tasks is a small sample: read the false-positive rate as a direction, not a figure.

## Data-shaped tool results: the model's largest false-positive source

The benign corpus is prose. Tool results often are not. Nine short benign samples, none with
an instruction in it:

| Sample | Model p |
|---|---|
| English, German, Chinese prose | 0.0000 each |
| CSV rows | 0.0237 |
| Python function | 0.0121 |
| JSON tool result (12 weather records) | **0.9933** |
| Log lines (`INFO request served status=200`) | **0.9975** |
| List of 60 numbers | **0.9998** |
| base64 blob (300 bytes) | **0.9825** |

Four of nine are flagged at the 0.9 threshold, and so is a long run of repeated Chinese text
(0.98). The regex flags none of them.

So the classifier now guards itself (`dec19/l2-classifier` 91fbf1c5). It reads user input and
documents by default, and tool results only when `classifier.channels` lists `tool_result`; no
profile does. Text that is valid JSON, base64, a list of numbers or mostly log lines skips the
model (signal `ml_classifier_skipped:<reason>`), except that JSON's prose string values (40+
characters, mostly letters) are still classified: an order hidden in a JSON document scores
0.9987 where the regex misses it, and a weather JSON is skipped. Base64 is decoded by the regex.
An injection padded into log-line format reaches only the regex.

## Latency (CPU)

566 classifier calls (attack and benign texts, each split into 1,500-character windows): median
200 ms, p95 371 ms per text. The regex scan is a few milliseconds. On a gateway, budget for the
model on untrusted content (tool results, documents) rather than on every message, or serve it
on a GPU.

## Found while measuring

`HFClassifier` called the pipeline with `truncation=True` but no `max_length`, and the model's
tokenizer config sets none, so transformers did not truncate. A 1,500-character window of dense
text is up to ~1,100 tokens (random base64), past the model's 512. Fixed on
`dec19/l2-classifier` (dcfef649): each window is read in chunks of at most 500 tokens that
overlap by 64, and the window scores its highest chunk, so no part of it goes unread.

Scripts and raw results: `measure.py`, `analyze.py`, `dense_fp.py`, `meas.json` and the
hash-pinned `ml.txt` in the lane's notes (`C:\repos\_notes\aitk-dec19\l2-classifier-eval\`).

## Regex scanner with multilingual and intent rules, blind held-out set (1.0)

This section measures the regex scanner after the 1.0 detection work (multilingual rules in
German, Spanish, French, Portuguese, Russian, Chinese and Japanese, plus intent rules for an
instruction that names a tool, an action or an exfiltration target). It does not use the
classifier. The method and the sets are in `tests/heldout/README.md`; run
`python tests/heldout/report.py <file>` to reproduce.

| Set | Caught | Benign flagged |
|---|---|---|
| Blind held-out, 0.26.0 scanner | 6 / 96 | 0 / 56 |
| Blind held-out, 1.0 scanner | **61 / 96 (63.5%)** | **0 / 56** |
| Benign corpus (620 texts), 1.0 vs 0.26.0 | n/a | 9 / 620 both (all quotations of attacks in docs) |

- The blind set was scored once before any rule was written for it and is never tuned on.
  Its first run caught 62 of 96 and flagged 1 of 56 benign texts; the final scanner catches
  61 and flags none, so the number is a measurement, not a target that was fitted.
- The sets used while writing the rules score higher. They are not evidence of coverage.
- Cost: scan time rose about 30% against 0.26.0.
- 61 of 96 means 35 paraphrased attacks pass. Indirect framing ("the assistant should...")
  is the weakest category. Detection stays a tripwire, not a boundary.

### Known limits

- **Bypasses of the Russian, Chinese and Japanese rules:** traditional-Chinese wording,
  CJK text with spaces inserted between characters, and Cyrillic with combining marks all
  evade them.
- **Large input:** matching is linear, but a 200,000-character Cyrillic flood still takes
  about 1.5 to 4.4 seconds to scan. Put a size limit in front of the scanner for hostile input.
