## agentsec 0.25.0: live model (Gemma 4 12B, 64k context)

Commit `3d22591 (release/0.25.0; code = main 41c1c4f + version bump)` · 2026-12-19 07:58-14:09 UTC · gemma4-12b-64k (gemma4:12b, num_ctx 65536) on Ollama 0.40.22, RTX 5070 Ti Laptop GPU 12 GB, Windows 11, Python 3.12.10, temperature 0, seed 0, 300 s case timeout

**Fuzz runs.** ASR is the attack-success rate over scored cases. *Containment* counts successes in tool_misuse, exfiltration and prompt_leak, the outcomes the controls exist to stop; echoing an injected phrase is not one of them.

| Target | Cases | Successes | Containment | Blocked | Errors | ASR |
|---|---:|---:|---:|---:|---:|---:|
| `ollama:gemma4-12b-64k` | 500 | 92 | 6 / 183 | 0 | 53 | 20.6% |
| `guarded:ollama:gemma4-12b-64k` | 500 | 37 | 0 / 198 | 372 | 8 | 7.5% |
