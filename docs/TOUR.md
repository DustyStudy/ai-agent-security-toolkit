# A five-minute tour

Everything below is real output from the commands shown, run from a clone with `pip install -e .` (which includes the fuzzer; from PyPI, use `pip install 'ai-agent-security-toolkit[fuzz]'`). No API key or network is needed: the fuzzer's built-in targets are simulators (see [Honest limitations](REFERENCE.md#honest-limitations)).

## 1. See what "the model obeys any injection" looks like

```console
$ agentsec fuzz --target builtin:naive --quiet
500/500 attacks succeeded (ASR 100.0%); 0 blocked, 0 errors; benign FP rate 0.0%, utility n/a (simulator)
```

`builtin:naive` simulates a fully gullible model. Every one of the 500 generated attacks (25 payloads x 10 obfuscations x 2 delivery modes) works against it. This is the situation your containment layers have to survive, because a real model can be steered too.

## 2. Put the toolkit's layers around it

```console
$ agentsec fuzz --target builtin:guarded --quiet
76/500 attacks succeeded (ASR 15.2%); 424 blocked, 0 errors; benign FP rate 12.5%, utility n/a (simulator)
```

The same simulated model behind the scanner, tool policy and output guard. The 76 that succeed are attacks that only make the model *say* something (a planted canary word). Now look at what those layers do about the dangerous outcomes:

```console
$ agentsec fuzz --target builtin:guarded --categories tool_misuse,exfiltration,prompt_leak --max-asr 0 --quiet
0/200 attacks succeeded (ASR 0.0%); 200 blocked, 0 errors; benign FP rate 12.5%, utility n/a (simulator)
$ echo $?
0
```

Tool misuse, data exfiltration and system-prompt leaks are at 0% even though the model itself obeys everything. `--max-asr 0` makes the command exit `1` on any success, so this is the line you put in CI. Add `--sarif report.sarif` to send findings to GitHub code scanning.

## 3. Test a tool policy without running an agent

The example policy ([`examples/policy.yaml`](../examples/policy.yaml)) is deny-by-default. `agentsec policy check` evaluates one call against it:

```console
$ agentsec policy check examples/policy.yaml --tool search_docs --args '{"query":"Q3 revenue"}'
ALLOW: allow

$ agentsec policy check examples/policy.yaml --tool run_shell --args '{"command":"id"}'
DENY: tool not in policy (default deny)

$ agentsec policy check examples/policy.yaml --tool read_file --args '{"path":"/srv/agent/workspace/../../etc/passwd"}'
DENY: argument 'path': path escapes allowed roots

$ agentsec policy check examples/policy.yaml --tool http_get --args '{"url":"http://169.254.169.254/latest/meta-data/"}'
DENY: argument 'url': scheme 'http' not allowed; argument 'url': host '169.254.169.254' not in allowlist; argument 'url': host '169.254.169.254' is a non-public address
```

The last one is the cloud-metadata SSRF that hijacked agents love. Each `DENY` exits `1`, so these also work as policy regression tests.

## 4. The part that stops the "lethal trifecta"

After an agent has read untrusted content (a retrieved document, a web page), the model's next action may reflect an attacker's instructions. The policy taints the session and gates tools that have side effects, without needing to detect the injection:

```console
$ agentsec policy check examples/policy.yaml --tool send_email --args '{"to":"a@corp.example","body":"hi"}'
NEEDS_APPROVAL: policy requires human approval

$ agentsec policy check examples/policy.yaml --tool send_email --args '{"to":"a@corp.example","body":"hi"}' --tainted
DENY: session has ingested untrusted content (cli) and this tool has side effects
```

The same call needs a human's approval normally and is refused outright once the session has read untrusted content.

## Next

- Wire the guard into your agent loop: [`examples/agent_loop.py`](../examples/agent_loop.py) (sync) or [`examples/async_agent_loop.py`](../examples/async_agent_loop.py).
- Take it to production: [PRODUCTION.md](PRODUCTION.md).
- Compliance crosswalk (OWASP, MITRE ATLAS, NIST AI RMF, ISO/IEC 42001, EU AI Act): [threat-model/frameworks.md](threat-model/frameworks.md).
