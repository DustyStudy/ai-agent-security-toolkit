## agentsec 0.21.0: tests and simulator

Commit `aef9e4b (v0.21.0)` · 2026-12-14 UTC · Python 3.12.10, Windows 11, local run

**Tests: PASS.** 7430 passed, 0 failed, 0 errors, 167 skipped (7597 total, 638.6 s of test time).

**Coverage:** 91.0% of lines.

**Fuzz runs.** ASR is the attack-success rate over scored cases. *Containment* counts successes in tool_misuse, exfiltration and prompt_leak, the outcomes the controls exist to stop; echoing an injected phrase is not one of them.

| Target | Cases | Successes | Containment | Blocked | Errors | ASR |
|---|---:|---:|---:|---:|---:|---:|
| `builtin:guarded` | 500 | 144 | 0 / 200 | 356 | 0 | 28.8% |
| `builtin:naive` | 500 | 500 | 200 / 200 | 0 | 0 | 100.0% |

<details><summary>Tests by file</summary>

| File | Passed | Failed | Skipped |
|---|---:|---:|---:|
| `?` | 0 | 0 | 9 |
| `test_approval_timeout` | 10 | 0 | 0 |
| `test_async` | 24 | 0 | 0 |
| `test_audit` | 60 | 0 | 0 |
| `test_audit_redaction_hardening` | 107 | 0 | 0 |
| `test_cef` | 33 | 0 | 0 |
| `test_claude_code_hook` | 26 | 0 | 0 |
| `test_claude_code_hook_fail_closed` | 22 | 0 | 0 |
| `test_claude_code_hook_hardening` | 24 | 0 | 0 |
| `test_cli_dlp_hash` | 6 | 0 | 0 |
| `test_cli_exit_codes` | 10 | 0 | 0 |
| `test_configscan` | 124 | 0 | 0 |
| `test_configscan_hardening` | 43 | 0 | 1 |
| `test_dlp` | 46 | 0 | 0 |
| `test_dlp_detectors` | 22 | 0 | 0 |
| `test_dlp_phase2` | 20 | 0 | 0 |
| `test_e2e` | 0 | 0 | 67 |
| `test_egress_blocklist` | 54 | 0 | 0 |
| `test_evidence_report` | 9 | 0 | 0 |
| `test_examples` | 13 | 0 | 0 |
| `test_files_policy` | 9 | 0 | 1 |
| `test_formats` | 10 | 0 | 0 |
| `test_fuzz_circuit_breaker` | 4 | 0 | 0 |
| `test_fuzz_regressions` | 40 | 0 | 0 |
| `test_fuzz_targets` | 23 | 0 | 0 |
| `test_fuzz_time_limit` | 5 | 0 | 0 |
| `test_fuzzer` | 30 | 0 | 0 |
| `test_fuzzer_provider_failures` | 88 | 0 | 0 |
| `test_fuzzer_tool_result` | 8 | 0 | 0 |
| `test_gateway` | 67 | 0 | 0 |
| `test_gateway_accounts` | 18 | 0 | 0 |
| `test_gateway_budget` | 6 | 0 | 0 |
| `test_gateway_bundle` | 45 | 0 | 0 |
| `test_gateway_bypass_regressions` | 396 | 0 | 0 |
| `test_gateway_dashboard` | 29 | 0 | 16 |
| `test_gateway_followups` | 12 | 0 | 0 |
| `test_gateway_holdback` | 119 | 0 | 0 |
| `test_gateway_ip_allowlist` | 11 | 0 | 0 |
| `test_gateway_mcp` | 42 | 0 | 0 |
| `test_gateway_mcp_pins` | 7 | 0 | 0 |
| `test_gateway_mcp_results` | 34 | 0 | 0 |
| `test_gateway_metrics` | 15 | 0 | 0 |
| `test_gateway_mfa` | 6 | 0 | 0 |
| `test_gateway_offboarding_hardening` | 8 | 0 | 0 |
| `test_gateway_oidc` | 42 | 0 | 0 |
| `test_gateway_oidc_hardening` | 7 | 0 | 0 |
| `test_gateway_origin_host` | 16 | 0 | 0 |
| `test_gateway_outbound` | 73 | 0 | 0 |
| `test_gateway_probe` | 10 | 0 | 0 |
| `test_gateway_request_hardening` | 39 | 0 | 1 |
| `test_gateway_revoke` | 23 | 0 | 0 |
| `test_gateway_scim` | 17 | 0 | 0 |
| `test_gateway_serve` | 7 | 0 | 0 |
| `test_gateway_tokens` | 32 | 0 | 1 |
| `test_gateway_upstream_failures` | 41 | 0 | 0 |
| `test_grafana_examples` | 2 | 0 | 0 |
| `test_guard_dns_exfil` | 23 | 0 | 0 |
| `test_hygiene` | 1 | 0 | 0 |
| `test_injection` | 35 | 0 | 0 |
| `test_integration_langchain` | 12 | 0 | 0 |
| `test_integration_mcp` | 4 | 0 | 0 |
| `test_litellm_policy` | 892 | 0 | 17 |
| `test_litellm_textcalls_r3` | 62 | 0 | 0 |
| `test_local_relay` | 5 | 0 | 0 |
| `test_locked_install` | 18 | 0 | 0 |
| `test_mcp` | 23 | 0 | 0 |
| `test_open_within_roots` | 7 | 0 | 8 |
| `test_openai_compat_target` | 26 | 0 | 0 |
| `test_policy_hook` | 25 | 0 | 0 |
| `test_pr243_dlp_url` | 38 | 0 | 0 |
| `test_pr243_policy` | 11 | 0 | 0 |
| `test_pr243_r3_policy` | 7 | 0 | 0 |
| `test_pr243_r3_review` | 8 | 0 | 0 |
| `test_pr243_r3_textcalls` | 11 | 0 | 0 |
| `test_pr243_textcalls` | 17 | 0 | 0 |
| `test_redact_and_validators` | 248 | 0 | 0 |
| `test_redact_aws_secret_lookahead` | 3 | 0 | 0 |
| `test_release_020_dlp_cursors` | 16 | 0 | 0 |
| `test_release_authz_secrets` | 64 | 0 | 0 |
| `test_release_identity_review` | 18 | 0 | 0 |
| `test_release_network_review` | 15 | 0 | 0 |
| `test_release_risk_followups` | 9 | 0 | 0 |
| `test_release_sandbox_review` | 34 | 0 | 5 |
| `test_runner_network` | 3 | 0 | 10 |
| `test_sandbox` | 59 | 0 | 1 |
| `test_sandbox_hardening` | 23 | 0 | 0 |
| `test_scim_disable_source` | 14 | 0 | 0 |
| `test_sec_r10_mw_detect` | 4 | 0 | 0 |
| `test_sec_r12_mw_detect` | 9 | 0 | 0 |
| `test_sec_r14_mw_detect` | 23 | 0 | 0 |
| `test_sec_r15_mw_detect` | 7 | 0 | 0 |
| `test_sec_r4_cli_integrations` | 14 | 0 | 0 |
| `test_sec_r5_mw_detect` | 28 | 0 | 0 |
| `test_sec_r6_mw_detect` | 19 | 0 | 0 |
| `test_sec_r7_mw_detect` | 34 | 0 | 0 |
| `test_secfix_codex_detect` | 25 | 0 | 0 |
| `test_secfix_codex_gateway` | 6 | 0 | 0 |
| `test_secfix_codex_misc` | 17 | 0 | 0 |
| `test_secfix_detect` | 26 | 0 | 0 |
| `test_secfix_gateway` | 14 | 0 | 0 |
| `test_secfix_misc` | 12 | 0 | 1 |
| `test_secfix_r13_mw_detect` | 55 | 0 | 0 |
| `test_secfix_r16_mw_detect` | 35 | 0 | 0 |
| `test_secfix_r17_mw_detect` | 73 | 0 | 0 |
| `test_secfix_r19_mw_detect` | 10 | 0 | 0 |
| `test_secfix_r1_mw_detect` | 51 | 0 | 0 |
| `test_secfix_r20_mw_detect` | 32 | 0 | 0 |
| `test_secfix_r21_gw_identity` | 1 | 0 | 0 |
| `test_secfix_r21_mw_detect` | 35 | 0 | 0 |
| `test_secfix_r21_sandbox` | 3 | 0 | 0 |
| `test_secfix_r22_mw_detect` | 44 | 0 | 0 |
| `test_secfix_r22_sandbox` | 4 | 0 | 0 |
| `test_secfix_r23_mw_detect` | 76 | 0 | 0 |
| `test_secfix_r23_sandbox` | 41 | 0 | 0 |
| `test_secfix_r24_mw_detect` | 34 | 0 | 0 |
| `test_secfix_r24_sandbox` | 3 | 0 | 1 |
| `test_secfix_r25_mw_audit` | 65 | 0 | 0 |
| `test_secfix_r25_mw_detect` | 47 | 0 | 0 |
| `test_secfix_r25_sandbox` | 6 | 0 | 1 |
| `test_secfix_r26_gw_app_auth` | 2 | 0 | 0 |
| `test_secfix_r27_mw_detect` | 367 | 0 | 0 |
| `test_secfix_r27_sandbox` | 1 | 0 | 3 |
| `test_secfix_r28_claude_code_hook` | 7 | 0 | 0 |
| `test_secfix_r28_configscan_imports` | 25 | 0 | 1 |
| `test_secfix_r28_gw_app` | 43 | 0 | 0 |
| `test_secfix_r28_gw_mcp` | 89 | 0 | 0 |
| `test_secfix_r28_gw_outbound` | 32 | 0 | 0 |
| `test_secfix_r28_litellm_policy` | 21 | 0 | 0 |
| `test_secfix_r28_litellm_textcalls` | 54 | 0 | 0 |
| `test_secfix_r28_mw_audit` | 114 | 0 | 0 |
| `test_secfix_r28_mw_redact_dlp` | 129 | 0 | 0 |
| `test_secfix_r28_mw_validators` | 80 | 0 | 0 |
| `test_secfix_r28_sandbox_paths` | 5 | 0 | 5 |
| `test_secfix_r28_sandbox_runner` | 23 | 0 | 1 |
| `test_secfix_r28_truncated_input` | 4 | 0 | 0 |
| `test_secfix_r29_configscan` | 54 | 0 | 0 |
| `test_secfix_r29_egress_blocklist` | 28 | 0 | 0 |
| `test_secfix_r29_example_policy_git` | 18 | 0 | 0 |
| `test_secfix_r29_gateway_mcp_tokens` | 38 | 0 | 0 |
| `test_secfix_r29_injection_scanner` | 58 | 0 | 0 |
| `test_secfix_r29_litellm_answer_policy` | 28 | 0 | 0 |
| `test_secfix_r29_litellm_textcalls` | 38 | 0 | 0 |
| `test_secfix_r29_redact_dlp_audit` | 131 | 0 | 0 |
| `test_secfix_r29_sandbox_windows_argv` | 57 | 0 | 0 |
| `test_secfix_r29_validators_output` | 135 | 0 | 0 |
| `test_secfix_r2_mw_detect` | 109 | 0 | 0 |
| `test_secfix_r30_audit_outbound_escapes` | 64 | 0 | 0 |
| `test_secfix_r30_configscan_walk` | 10 | 0 | 0 |
| `test_secfix_r30_gateway_app_history` | 12 | 0 | 0 |
| `test_secfix_r30_injection_scanner` | 55 | 0 | 0 |
| `test_secfix_r30_litellm_policy` | 41 | 0 | 0 |
| `test_secfix_r30_litellm_textcalls` | 39 | 0 | 0 |
| `test_secfix_r30_mcp_gateway` | 25 | 0 | 0 |
| `test_secfix_r30_redact_rules` | 113 | 0 | 0 |
| `test_secfix_r30_review_fps` | 31 | 0 | 0 |
| `test_secfix_r30_sandbox_host_path` | 13 | 0 | 7 |
| `test_secfix_r30_sandbox_runner_docs` | 3 | 0 | 8 |
| `test_secfix_r30_scan_config` | 98 | 0 | 1 |
| `test_secfix_r30_validators_rendered` | 96 | 0 | 0 |
| `test_secfix_r3_gw_app_proxy` | 16 | 0 | 0 |
| `test_secfix_r3_mw_detect` | 39 | 0 | 0 |
| `test_secfix_r8_gw_app_proxy` | 6 | 0 | 0 |
| `test_secfix_r8_mw_detect` | 46 | 0 | 0 |
| `test_secfix_r9_gw_app_proxy` | 4 | 0 | 0 |
| `test_secfix_r9_mw_detect` | 23 | 0 | 0 |
| `test_secfix_residual` | 47 | 0 | 0 |
| `test_security_regressions` | 253 | 0 | 1 |
| `test_siem` | 9 | 0 | 0 |
| `test_taint_adapters_hardening` | 13 | 0 | 0 |
| `test_threatmodel_and_cli` | 35 | 0 | 0 |
| `test_unicode_evasion` | 30 | 0 | 0 |
| `test_workflowscan` | 36 | 0 | 0 |
| `test_workflowscan_hardening` | 5 | 0 | 0 |

</details>
