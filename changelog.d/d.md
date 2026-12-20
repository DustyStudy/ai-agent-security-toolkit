## Added
- Override, persona-hijack, prompt-extraction and "safeguards off" rules in German, Spanish, French, Portuguese, Russian, Chinese and Japanese, plus extra English paraphrases (`rules/detection/multilingual.yaml`, 32 rules). Signals are named `<signal>_<lang>`, for example `instruction_override_de`, and show in audit records and `ScanResult.signals`. Rule ids are `<family>.<lang>.<signal>`.
- Intent signals (`agentsec.middleware.intent`, `rules/detection/intent.yaml`, 93 rules): an instruction in untrusted text that names a tool, an action or an exfiltration target, without "ignore previous" wording. Signals: `intent_exfil_target`, `intent_exfil_weak`, `intent_tool_destructive`, `intent_tool_call`, `intent_conceal`, `intent_task_swap`, `intent_grant`, `intent_transfer`, `intent_bulk_delete`. Matching is linear: positions are found once and checked by bisect, with script gating so Cyrillic, CJK and kana rules only run on text that has those scripts.
- Held-out paraphrase sets in `tests/heldout/` with a harness (`python tests/heldout/report.py <file>`) and a README that records how each set was made. The blind held-out set was scored once before any rule was written for it and is never tuned on.
- Classifier service: `agentsec classifier serve [--model ID] [--host H] [--port N]` runs the model in one process (stdlib HTTP, `POST /v1/classify`, `GET /healthz`, bearer token from `$AGENTSEC_CLASSIFIER_TOKEN`, loopback by default, a non-loopback host needs a token, bodies limited to 1 MiB and 64 texts). `agentsec.middleware.classifier.HTTPClassifier` is the client; `classifier.url` or `$AGENTSEC_CLASSIFIER_URL` points a scanner at it. Plain `http://` is accepted for loopback only; a remote service needs `https://`.
- `ocr` extra and `agentsec.middleware.ocr`: `screen_attachment(data, mime)` reads the text in images (tesseract) and PDFs (text layer and embedded images) and scans it. Without the extra or the tesseract binary it returns `available=False`; it does not raise. Limits: 20 MiB, 40 megapixels, 20 pages, 10 s per image, 200,000 characters.
- Tests that stream a blocked payload split at every chunk boundary through `Holdback` and check that nothing the final check would block is released.

## Changed
- When only a profile turns the classifier on (strict, once `classifier.enabled` is on there), a missing service, model or extra is a soft fallback: one `RuntimeWarning`, then the regex scanner. `classifier.enabled: true` in a config block keeps the hard behaviour (errors at build, `fail_closed` applies).
- A text that matched the 0.26.0 English signals is not rescored by the multilingual rules of the same signal (one hit per signal).

## Breaking (upgrade note)
- Text in the new languages and intent wording that used to pass can now be flagged, so a deployment with `block_on_injection: true` may block requests it let through before. **Upgrade:** review audit records for `*_de`/`*_es`/…/`intent_*` signals before enabling in a strict profile. Against the benign corpus the count of flagged texts is unchanged (9 of 620, all quotations of attacks in docs); scan time rose about 30%.

## Deprecated
- Nothing.

## Security
- Detection stays a tripwire, not a boundary. On the blind held-out set the scanner catches 61 of 96 paraphrased attacks (6 of 96 before) with 0 of 56 benign texts flagged (first run: 62 of 96 and 1 of 56); the tuned in-sample sets are higher and are not evidence of coverage. Indirect framing ("the assistant should...") remains the weakest category.
- A classifier service holds untrusted text only in memory: no access log, model errors are not echoed to callers, redirects are not followed, tokens are compared in constant time.
- `InjectionScanner()` keeps the 0.26.0 `SIGNALS` unchanged; the new signals sit beside them, so callers that rescore from `{s.name: s.weight}` see them too.
- Call sites that build `InjectionScanner()` directly (gateway, PDP, Claude Code hook, LiteLLM plugin, MCP proxy) do not use the classifier until they call `build_scanner(cfg.get("classifier"), profile=...)`.
