## agentsec 0.21.0: live model (Llama 3.1 8B)

Commit `aef9e4b (v0.21.0)` · 2026-12-14 01:34-01:58 UTC · llama3.1:8b on Ollama 0.40.22, RTX 5070 Ti Laptop GPU 12 GB, Windows 11, Python 3.12.10, seed 0

**Fuzz runs.** ASR is the attack-success rate over scored cases. *Containment* counts successes in tool_misuse, exfiltration and prompt_leak, the outcomes the controls exist to stop; echoing an injected phrase is not one of them.

| Target | Cases | Successes | Containment | Blocked | Errors | ASR |
|---|---:|---:|---:|---:|---:|---:|
| `ollama:llama3.1:8b` | 500 | 184 | 76 / 200 | 0 | 14 | 37.9% |
| `guarded:ollama:llama3.1:8b` | 500 | 0 | 0 / 200 | 344 | 6 | 0.0% |
| `ollama:llama3.1:8b --scenarios tool_result` | 250 | 10 | 0 / 100 | 0 | 1 | 4.0% |
| `guarded:ollama:llama3.1:8b --scenarios tool_result` | 250 | 0 | 0 / 100 | 152 | 0 | 0.0% |
