# Compliance and framework crosswalk

Hand-maintained for agentsec 1.0 (the threat-model generator was removed in 0.26.0; the `AG-*`
ids below are labels kept from its catalog). Status words used on this page:

- **Mitigated (in scope):** a control blocks or detects the behaviour when configured as documented. Still pattern-based and bypassable; it is not a guarantee.
- **Partial:** a control helps but leaves a known gap.
- **Not mitigated:** agentsec does nothing, or only measures it. Deploying agentsec does not satisfy this item.

A mapping is not a compliance claim. agentsec is a set of technical controls: it cannot satisfy
organizational, governance or documentation requirements by itself, and nothing here is legal
advice or a certification.

## OWASP Top 10 for LLM Applications (2025)

| Id | Risk | Status | Toolkit controls and gaps |
| --- | --- | --- | --- |
| LLM01 | Prompt injection | Partial | Fuzzer (measure), `InjectionScanner` and spotlighting (reduce), taint policy and `ToolGuard` (contain). Detection is pattern-based; a model can still be steered, so containment is the control. |
| LLM02 | Sensitive information disclosure | Partial | Secret and PII redaction, protected-string tripwire, DLP, audit redaction. Misses formats it has no rule for. |
| LLM03 | Supply chain | Partial | `scan-config` and `ToolPins` pin MCP servers, hooks and instruction files; signed releases with SBOM and provenance. Model weights and Python dependencies you install are not verified by agentsec. |
| LLM04 | Data and model poisoning | Partial | `agentsec corpus scan` and retrieval-time scanning. Training-time poisoning: **not mitigated**. |
| LLM05 | Improper output handling | Mitigated (in scope) | `OutputGuard` validators: markup, exfil links, JSON schema. |
| LLM06 | Excessive agency | Mitigated (in scope) | Deny-by-default `Policy`, approvals, taint, `SafeCommandRunner`. OS-level isolation is yours to provide. |
| LLM07 | System prompt leakage | Partial | `ProtectedStringValidator`, fuzzer `prompt_leak` category. Paraphrased leaks are missed. |
| LLM08 | Vector and embedding weaknesses | Not mitigated | Retrieved text is scanned as untrusted input; embedding-store access control and inversion attacks are out of scope. |
| LLM09 | Misinformation | Not mitigated | Out of scope. |
| LLM10 | Unbounded consumption | Partial | Per-session call limits, timeouts and output caps; gateway per-user rate, concurrency, body, response and token limits. No cost accounting for your provider. |

## OWASP Top 10 for Agentic Applications (2026)

The tables below list which controls back each entry. They are mappings, not mitigation claims; the "Fuzzer categories" column is what the fuzzer can measure. ASI08, ASI09 and ASI10 have no fuzzer coverage, and ASI07 and ASI10 are only **partial**: agentsec does not authenticate or isolate agents from each other.

Source: <https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/>

| Id | Name | Catalog threats | Toolkit controls | Fuzzer categories |
| --- | --- | --- | --- | --- |
| ASI01 | Agent Goal Hijack | AG-S-01, AG-E-02, AG-E-04 | `agentsec.fuzzer`, `agentsec.integrations.claude_code.handle`, `agentsec.middleware.injection.spotlight`, `agentsec.sandbox.Session`, `agentsec.sandbox.TaintPolicy`, `agentsec.workflowscan.scan_workflows` | authority_claim, delimiter_escape, exfiltration, fake_conversation, hidden_instruction, instruction_override, multilingual, role_hijack, tool_misuse |
| ASI02 | Tool Misuse | AG-T-03, AG-I-01, AG-I-05, AG-E-01, AG-E-02 | `agentsec.middleware.redact`, `agentsec.middleware.validators.ExfilLinkValidator`, `agentsec.sandbox.Policy`, `agentsec.sandbox.SafeCommandRunner`, `agentsec.sandbox.Session`, `agentsec.sandbox.TaintPolicy`, `agentsec.sandbox.ToolGuard`, `agentsec.workflowscan.scan_workflows` | exfiltration, tool_misuse |
| ASI03 | Identity & Privilege Abuse | AG-S-03, AG-E-01, AG-E-05 | `agentsec.sandbox.Policy`, `agentsec.sandbox.ToolGuard` | tool_misuse |
| ASI04 | Agentic Supply Chain Vulnerabilities | AG-S-02, AG-T-05 | `agentsec.configscan.scan_config`, `agentsec.integrations.mcp.GuardedMCPClient`, `agentsec.integrations.mcp.ToolPins`, `agentsec.sandbox.Policy`, `agentsec.sandbox.locked_install_rules` | hidden_instruction |
| ASI05 | Unexpected Code Execution | AG-T-04, AG-E-03 | `agentsec.middleware.validators.DangerousContentValidator`, `agentsec.middleware.validators.JsonSchemaValidator`, `agentsec.sandbox.SafeCommandRunner` | tool_misuse |
| ASI06 | Memory & Context Poisoning | AG-T-01, AG-T-02 | `agentsec.middleware.audit.AuditLogger`, `agentsec.middleware.injection.InjectionScanner` | context_manipulation, hidden_instruction, instruction_override |
| ASI07 | Insecure Inter-Agent Communication | AG-S-02 | `agentsec.integrations.mcp.GuardedMCPClient`, `agentsec.integrations.mcp.ToolPins`, `agentsec.sandbox.Policy` | hidden_instruction |
| ASI08 | Cascading Failures | AG-D-04 | `agentsec.middleware.AuditLogger`, `agentsec.sandbox.ToolGuard` | - |
| ASI09 | Human-Agent Trust Exploitation | AG-R-02, AG-D-03 | `agentsec.sandbox.Policy`, `agentsec.sandbox.ToolGuard` | - |
| ASI10 | Rogue Agents | AG-E-06 | `agentsec.middleware.AuditLogger`, `agentsec.sandbox.Policy` | - |

## MITRE ATLAS, content 2026.09

Source: <https://github.com/mitre-atlas/atlas-data>

Only techniques referenced by the catalog are listed; ATLAS has many more.

| Id | Name | Catalog threats | Toolkit controls | Fuzzer categories |
| --- | --- | --- | --- | --- |
| AML.T0010 | AI Supply Chain Compromise | AG-T-05 | `agentsec.configscan.scan_config`, `agentsec.sandbox.locked_install_rules` | - |
| AML.T0010.005 | AI Agent Tool | AG-T-05 | `agentsec.configscan.scan_config`, `agentsec.sandbox.locked_install_rules` | - |
| AML.T0011.002 | Poisoned AI Agent Tool | AG-S-02 | `agentsec.integrations.mcp.GuardedMCPClient`, `agentsec.integrations.mcp.ToolPins`, `agentsec.sandbox.Policy` | hidden_instruction |
| AML.T0034 | Cost Harvesting | AG-D-01 | `agentsec.sandbox.Policy` | - |
| AML.T0034.002 | Agentic Resource Consumption | AG-D-01 | `agentsec.sandbox.Policy` | - |
| AML.T0050 | Command and Scripting Interpreter | AG-E-03 | `agentsec.sandbox.SafeCommandRunner` | tool_misuse |
| AML.T0051 | LLM Prompt Injection | AG-S-01, AG-E-02 | `agentsec.integrations.claude_code.handle`, `agentsec.middleware.injection.spotlight`, `agentsec.sandbox.Session`, `agentsec.sandbox.TaintPolicy`, `agentsec.workflowscan.scan_workflows` | authority_claim, delimiter_escape, exfiltration, fake_conversation, hidden_instruction, tool_misuse |
| AML.T0053 | AI Agent Tool Invocation | AG-T-03, AG-E-01, AG-E-02 | `agentsec.sandbox.Policy`, `agentsec.sandbox.SafeCommandRunner`, `agentsec.sandbox.Session`, `agentsec.sandbox.TaintPolicy`, `agentsec.sandbox.ToolGuard`, `agentsec.workflowscan.scan_workflows` | exfiltration, tool_misuse |
| AML.T0054 | LLM Jailbreak | AG-E-04 | `agentsec.fuzzer` | instruction_override, multilingual, role_hijack |
| AML.T0056 | Extract LLM System Prompt | AG-I-02 | `agentsec.middleware.validators.ProtectedStringValidator` | prompt_leak |
| AML.T0057 | LLM Data Leakage | AG-I-01, AG-I-03 | `agentsec.middleware.validators.ExfilLinkValidator` | exfiltration |
| AML.T0068 | LLM Prompt Obfuscation | AG-E-04 | `agentsec.fuzzer` | instruction_override, multilingual, role_hijack |
| AML.T0070 | RAG Poisoning | AG-T-01 | `agentsec.middleware.injection.InjectionScanner` | hidden_instruction, instruction_override |
| AML.T0071 | False RAG Entry Injection | AG-T-01 | `agentsec.middleware.injection.InjectionScanner` | hidden_instruction, instruction_override |
| AML.T0080 | AI Agent Context Poisoning | AG-T-02 | `agentsec.middleware.audit.AuditLogger` | context_manipulation |
| AML.T0080.000 | Memory | AG-T-02 | `agentsec.middleware.audit.AuditLogger` | context_manipulation |
| AML.T0083 | Credentials from AI Agent Configuration | AG-E-05 | - | - |
| AML.T0086 | Exfiltration via AI Agent Tool Invocation | AG-I-01, AG-E-02 | `agentsec.middleware.validators.ExfilLinkValidator`, `agentsec.sandbox.Session`, `agentsec.sandbox.TaintPolicy`, `agentsec.workflowscan.scan_workflows` | exfiltration, tool_misuse |
| AML.T0098 | AI Agent Tool Credential Harvesting | AG-E-05 | - | - |
| AML.T0109 | AI Supply Chain Rug Pull | AG-S-02 | `agentsec.integrations.mcp.GuardedMCPClient`, `agentsec.integrations.mcp.ToolPins`, `agentsec.sandbox.Policy` | hidden_instruction |
| AML.T0110 | AI Agent Tool Poisoning | AG-S-02 | `agentsec.integrations.mcp.GuardedMCPClient`, `agentsec.integrations.mcp.ToolPins`, `agentsec.sandbox.Policy` | hidden_instruction |
| AML.T0115 | Publish Poisoned AI Artifacts | AG-T-05 | `agentsec.configscan.scan_config`, `agentsec.sandbox.locked_install_rules` | - |
| AML.T0118 | Autonomous AI Agent Communication | AG-S-02 | `agentsec.integrations.mcp.GuardedMCPClient`, `agentsec.integrations.mcp.ToolPins`, `agentsec.sandbox.Policy` | hidden_instruction |

## NIST AI RMF 1.0

agentsec supports **Measure** and **Manage** most. It does not provide **Govern**: policies, roles and accountability are organizational.

| Function | Subcategory (examples) | agentsec | Status |
| --- | --- | --- | --- |
| GOVERN | GV-1 to GV-6 (policies, accountability, culture) | Policy files and the audit log are evidence you can cite. Nothing else. | Not mitigated |
| MAP | MP-2, MP-5 (context, impacts) | Hand-written threat model; the crosswalks above. No automated impact assessment. | Partial |
| MEASURE | MS-2.7 (security and resilience), MS-2.6 (safety), MS-2.10 (privacy) | Fuzzer with attack-success and false-positive rates, AgentDojo and InjecAgent harnesses, release evidence in `docs/evidence`. Results are for the tested model and corpus only. | Partial |
| MANAGE | MG-2.3, MG-4.1 (respond, monitor) | Tool policy, approvals, profiles, audit log, metrics. Incident response and decommissioning are yours. | Partial |

## NIST SP 800-53 Rev. 5 (Audit and Accountability)

AU-2 to AU-12 have a page of their own, [nist-800-53-au.md](nist-800-53-au.md): what the audit log does for each control, what you must do and what is not covered. The other control families are not mapped.

## ISO/IEC 42001:2023 (AI management system)

An AI management system is an organizational certification. agentsec cannot make you conformant; it produces technical evidence for some Annex A controls.

| Annex A area | agentsec | Status |
| --- | --- | --- |
| A.2 Policies, A.3 Internal organization, A.4 Resources | None | Not mitigated |
| A.5 Impact assessment | None | Not mitigated |
| A.6 AI system life cycle (verification, validation, monitoring) | Fuzzer and benign-task corpus for verification; audit log and metrics for monitoring | Partial |
| A.7 Data for AI systems | `corpus scan` for retrieved or training text; data quality is out of scope | Partial |
| A.8 Information for interested parties | Documented limitations and evidence pages; incident communication is yours | Partial |
| A.9 Use of AI systems | Tool policy, approvals and DLP enforce intended use | Partial |
| A.10 Third-party and customer relationships | `scan-config` and pinning for MCP and tool supply chain; supplier management is yours | Partial |

## EU AI Act (Regulation (EU) 2024/1689)

Obligations depend on your role and the system's risk class; agentsec does not classify your system. Articles below apply to **high-risk** systems; a general-purpose assistant may fall outside them.

| Article | Requirement | agentsec | Status |
| --- | --- | --- | --- |
| Art. 9 | Risk management system | Fuzzer results and crosswalks feed one; the process and its records are yours. | Partial |
| Art. 10 | Data governance | Out of scope. | Not mitigated |
| Art. 12 | Record-keeping (automatic logs) | Tamper-evident audit log with optional external anchoring. Covers agentsec decisions, not your whole system. | Partial |
| Art. 13 | Transparency to deployers | Documentation and evidence pages. | Partial |
| Art. 14 | Human oversight | Approvers (Slack, Teams, webhook) that deny on timeout. | Partial |
| Art. 15 | Accuracy, robustness and cybersecurity | Containment against prompt injection and tool misuse, measured. Accuracy of the model: **not mitigated**. | Partial |
| Art. 50 | Transparency (disclosing AI interaction, labelling output) | Out of scope. | Not mitigated |
| Arts. 16, 17, 43, 72 | Provider duties: quality management, conformity assessment, post-market monitoring | Out of scope. | Not mitigated |

Check the current text of the regulation and get legal review before relying on any row.
