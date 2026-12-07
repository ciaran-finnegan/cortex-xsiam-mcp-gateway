# Security Review Checklist

A checklist for a security reviewer to run before production use. Each item
names the setting or page that meets it and a way to check it: a command, a test
or a log line that exists. It does not replace a review of your own deployment.
The gateway is in alpha, and live validation against a non-production tenant is
still an open roadmap item ([Roadmap](ROADMAP.md)).

How to use it:

- Work through the groups in order. Record the result and the evidence for each
  item.
- "Test" items name a test in this repository. They show that the code behaves as
  described. They do not show that your deployment is configured correctly, so
  pair each with the "Check in your deployment" step.
- Run the tests from the repository root with
  `poetry run pytest -q tests/<file>.py::<test>`. The full suite is
  `poetry run pytest -q`.
- A reviewer who finds an item they cannot verify should mark it unverified, not
  passed.

Related pages: [Security Model](SECURITY_MODEL.md),
[Reference Architectures](REFERENCE_ARCHITECTURES.md),
[Deployment Examples](DEPLOYMENT_EXAMPLES.md),
[Configuration](CONFIGURATION.md), [Audit Logging](AUDIT_LOGGING.md).

## Project review focus

The repository's own review instructions (`CLAUDE.md`) name these focus areas.
They apply to a deployment review as much as to a code review.

| Focus | Where this checklist covers it |
| --- | --- |
| Authn and authz bypasses | [Identity](#1-identity), [Tool policy](#2-tool-policy) |
| Dataset policy bypasses | [Dataset policy](#3-dataset-policy) |
| Raw XQL exposure | [Raw XQL](#4-raw-xql) |
| Missing audit events or sensitive audit fields | [Audit](#8-audit) |
| Unsafe dependency updates | [Supply chain](#12-supply-chain) |
| Workflow permission issues | [Supply chain](#12-supply-chain) |
| Secret handling | [Credential handling](#7-credential-handling) |
| Prompt-injection risk in agent-facing tools | [Learning and model use](#11-learning-and-model-use) |
| Missing tests for security behaviour | Every group lists the tests; [Supply chain](#12-supply-chain) covers CI |

## 1. Identity

| # | Check | Met by | How to verify |
| --- | --- | --- | --- |
| 1.1 | HTTP does not run without a verified identity. | `MCP_IDENTITY_AUTH_MODE` is not `none`. `MCP_ALLOW_UNAUTHENTICATED_HTTP` is unset or `false`. | Test: `test_security_regressions.py::test_http_transport_requires_verified_identity_by_default`. Check in your deployment: read the running settings, then `curl -s -o /dev/null -w '%{http_code}\n' -X POST https://gateway.example.test/api/v1/stream/mcp` must print `401`. |
| 1.2 | `/ping/` is the only path that needs no identity. | `src/service/cortex_mcp/identity_middleware.py` | Test: `test_identity_policy_credentials.py::test_identity_middleware_allows_health_check_without_identity` and `::test_identity_middleware_requires_identity_for_mcp_paths`. |
| 1.3 | No default groups in production. | `LOG_SEARCH_DEFAULT_GROUPS` empty. | Read the running settings. Default groups are for stdio development only. |
| 1.4 | Entra mode checks audience, issuer, signature and expiry. | `ENTRA_AUDIENCE` (required), `ENTRA_TENANT_ID` or `ENTRA_ISSUER`, `ENTRA_REQUIRED_SCOPES`. | Test: `test_identity_policy_credentials.py::test_entra_bearer_rejects_wrong_audience`. Check in your deployment: a token issued for another application gets `401`. |
| 1.5 | Policy keys match the claims your tokens carry. | `TOOL_ACCESS_POLICY`, `LOG_SEARCH_DATASET_POLICY`, `ENTRA_GROUPS_CLAIM`, `ENTRA_ROLES_CLAIM`. | Decode a real token for each role, compare the `groups` and `roles` values with the policy keys, and check `tools/list` for that role (item 2.2). Know that Entra omits the `groups` claim above its group limit and the gateway does not follow the overage pointer. See [Reference Architectures](REFERENCE_ARCHITECTURES.md#a-direct-entra-id-token-validation). |
| 1.6 | Gateway mode: forged or replayed identity is rejected. | `MCP_GATEWAY_SHARED_SECRET`, `MCP_GATEWAY_ALLOWED_ISSUERS` (set it), `MCP_GATEWAY_MAX_CLOCK_SKEW_SECONDS`, `MCP_GATEWAY_NONCE_CACHE_SIZE`. | Tests: `test_identity_policy_credentials.py::test_gateway_headers_validate_signed_identity`, `::test_gateway_headers_reject_tampered_identity`; `test_security_regressions.py::test_signed_gateway_assertion_cannot_be_replayed`, `::test_gateway_nonce_cache_saturation_fails_closed_without_evicting_live_entries`. Check in your deployment: the gateway port is reachable only from the AI gateway (item 9.2), and the cache size fits your request rate. |
| 1.7 | API key mode, if used: hashes only, expiry set, malformed registry stops the start. | `MCP_API_KEYS` with `sha256`, `expires`, `disabled`. | Tests: `test_api_key_identity.py::test_api_key_registry_hash_is_not_a_credential`, `::test_malformed_api_key_registry_stops_the_server_at_start`, `::test_api_key_expires_at_start_of_expiry_date`, `::test_api_keys_are_not_accepted_in_other_modes`. Log line: `API key rejected: key_id=`. Limit: no second factor and no rate limit. Test group only. |
| 1.8 | One gateway process. | [Deployment Examples](DEPLOYMENT_EXAMPLES.md#exactly-one-replica) | Count the running replicas. More than one breaks the replay cache, the cost guard totals and session state. |
| 1.9 | The audit trail names a person. | The principal claim: `ENTRA_PRINCIPAL_CLAIMS`, the gateway's principal header, or the registry `principal`. | Make a call as a test user and read `principal.id` in the audit event. The event does not record the identity mode, issuer or key id. |

## 2. Tool policy

| # | Check | Met by | How to verify |
| --- | --- | --- | --- |
| 2.1 | Every tool call is checked against the caller's groups. | `TOOL_ACCESS_POLICY`, `src/service/cortex_mcp/tool_policy_middleware.py` | Test: `test_identity_policy_credentials.py::test_tool_policy_allows_group_tool_and_denies_other_tool`. |
| 2.2 | A caller sees only the tools it may call, and sees none without verified identity. | `tools/list` filtering. | Tests: `test_engagement.py::test_list_tools_hides_group_denied_and_mode_hidden_tools`, `::test_list_tools_fails_closed_without_verified_identity`. Check in your deployment: call `tools/list` as each role and compare with the policy. |
| 2.3 | `*` is held only by groups that should hold everything. | `TOOL_ACCESS_POLICY`. A `*` grant also gives the always-registered `get_case_details` and `get_alert_playbook_run`. | Read the policy. List every group with `*`. |
| 2.4 | Engagement modes only narrow access. | [Engagement Modes](ENGAGEMENT_MODES.md#modes-only-narrow-access) | Tests: `test_engagement.py::test_no_mode_grants_a_tool_or_dataset_the_groups_deny`, `::test_mode_only_removes_from_group_grants`, `::test_mode_policy_rejects_grants_unknown_modes_and_unsafe_values`. |
| 2.5 | The mode is declared by the agent, so it is not an authorization boundary. | [Security Model](SECURITY_MODEL.md#known-gaps) | Do not rely on a mode to protect a tool that group policy grants. |
| 2.6 | A tool refused by policy is audited as denied. | Audit middleware. | Test: `test_engagement.py::test_mode_hidden_tool_is_denied_on_call_and_audited`. Check in your deployment: call a tool your role lacks and find the event with `outcome=denied`. |
| 2.7 | Custom policy includes the new tool names. | [Upgrading](UPGRADING.md#settings-whose-default-changed) | After an upgrade, check that each group can call what it needs and nothing more. |

## 3. Dataset policy

| # | Check | Met by | How to verify |
| --- | --- | --- | --- |
| 3.1 | Each group sees only its datasets. `*` is limited to groups that need all of them. | `LOG_SEARCH_DATASET_POLICY` | Tests: `test_logs.py::test_dataset_policy_denies_unassigned_dataset`, `test_investigation_helpers.py::test_firewall_helper_enforces_dataset_policy`. Check in your deployment: as a restricted role, call `list_log_datasets` and `query_dataset` on a dataset outside the policy. |
| 3.2 | Every typed query names one dataset, and continuation re-checks policy. | `query_dataset`, `continue_dataset_query` | Tests: `test_dataset_query.py::test_continue_dataset_query_uses_cursor_seek_and_rechecks_policy`, `::test_cursor_is_encrypted_principal_bound_and_policy_bound`. |
| 3.3 | A cursor cannot cross principal, mode or case. | `DATASET_QUERY_CURSOR_SECRET`, `DATASET_QUERY_CURSOR_TTL_SECONDS` | Tests: `test_engagement.py::test_cursor_cannot_cross_modes_or_cases`, `::test_continuation_cursor_is_rejected_after_mode_change`. The secret is set, long and random, and comes from the secret store. |
| 3.4 | Results are capped. | `DATASET_QUERY_MAX_ROWS`, `_MAX_FIELDS`, `_MAX_FILTERS`, `_MAX_METRICS`, `_MAX_GROUP_FIELDS`, `_MAX_RESPONSE_BYTES`, `_MAX_CELL_CHARS`, `_MAX_TIMEFRAME_MS`, `XQL_MAX_CONCURRENT_QUERIES` | Test: `test_dataset_query.py::test_result_budget_truncates_cells_fields_and_total_bytes`. Read the running values. Field-level redaction does not exist ([Roadmap](ROADMAP.md)): a role that may query a dataset can read every field it can project. |
| 3.5 | The catalogue overlay is outside the repository and valid. | `DATASET_CATALOGUE_OVERLAY_PATH` | Tests: `test_dataset_catalogue.py::test_server_startup_fails_when_overlay_is_invalid`, `::test_overlay_entries_reject_unsafe_content`. |
| 3.6 | Helpers apply the same policy. | [Investigation Helpers](INVESTIGATION_HELPERS.md) | Test: `test_investigation_helpers.py::test_helper_query_budget_is_enforced`. |

## 4. Raw XQL

| # | Check | Met by | How to verify |
| --- | --- | --- | --- |
| 4.1 | Only high-trust groups can run `execute_xql_query`, and they also hold a `*` dataset grant. | `RAW_XQL_PRIVILEGED_GROUPS`, `LOG_SEARCH_DATASET_POLICY` | Tests: `test_security_regressions.py::test_raw_xql_requires_privileged_group_and_all_dataset_grant`, `test_audit.py::test_raw_xql_authorization_denies_non_privileged_group`. |
| 4.2 | Raw XQL is hidden until a mode is set. | `operations` and `unset` hide `execute_xql_query`. | Call `tools/list` in a new session and confirm the tool is absent. Test: `test_engagement.py::test_mode_hidden_tool_is_denied_on_call_and_audited`. |
| 4.3 | A raw query must end in a numeric `limit`, and a limit in a comment does not count. | `DATASET_QUERY_MAX_ROWS` | Tests: `test_raw_xql_comments.py::test_limit_written_only_inside_a_comment_does_not_satisfy_the_terminal_limit`, `::test_real_terminal_limit_is_clamped_and_comments_are_removed_before_submission`. |
| 4.4 | Raw queries carry a bounded timeframe and pass the cost guard. | `DATASET_QUERY_MAX_TIMEFRAME_MS`, cost guard | Test: `test_cost_guard.py::test_raw_query_tools_require_a_bounded_timeframe_before_execution`. |
| 4.5 | Query text is not stored in the audit log. | `AUDIT_LOG_INCLUDE_QUERY_TEXT=false` | Test: `test_audit.py::test_audit_argument_summary_hashes_query_text_by_default`. Check in your deployment: an event holds `request.query_sha256`, not the query. |
| 4.6 | No tool takes a natural-language query or a caller-chosen tenant. | Tool signatures | Tests: `test_agent_log_workflow.py::test_search_logs_signature_has_no_natural_language_query`, `test_mcp_contract.py::test_log_tools_do_not_expose_raw_query_or_caller_selected_tenant`. |

## 5. Cost guard and quota reserve

| # | Check | Met by | How to verify |
| --- | --- | --- | --- |
| 5.1 | The guard is on. | `COST_GUARD_ENABLED=true` (default) | Read the running value. |
| 5.2 | The tenant's daily budget is set, so the reserve can be checked. | `COST_GUARD_DAILY_QUOTA_UNITS` | The start-up log has no line beginning "COST_GUARD_DAILY_QUOTA_UNITS is not set". |
| 5.3 | The reserve fits the tenant's automation and cannot be approved away. | `reserve_units` per mode, set with `ENGAGEMENT_MODE_POLICY`. [Engagement Modes](ENGAGEMENT_MODES.md#sizing-the-reserve-and-budgets-for-incident-days) | Test: `test_cost_guard.py::test_reserve_refuses_any_class_and_approval_cannot_override_it`. Compare the reserve with a busy day's automation spend. |
| 5.4 | Approval is by elicitation, and typed approval is capped. | `COST_GUARD_ELICITATION_ENABLED`, `COST_GUARD_APPROVAL_DAILY_CAP_UNITS` | Tests: `test_cost_guard.py::test_declined_elicitation_refuses_even_with_an_approval_argument`, `::test_approval_cap_is_per_principal`. A typed `approval` is a record, not proof of a human. |
| 5.5 | The session budget is enforced and fails closed. | `session_budget_units` per mode | Tests: `test_engagement.py::test_an_exhausted_session_budget_refuses_with_the_cost_guard_shape_and_cannot_be_approved`, `::test_an_unreadable_session_record_refuses_queries_instead_of_disabling_the_budget`, `::test_a_corrupt_case_file_refuses_queries_with_budget_unknown`. |
| 5.6 | Estimates are measured, not only seed values. | `TENANT_PACK_DIR` with the learner running | The start-up log has no line beginning "TENANT_PACK_DIR is not set or learning is off". |
| 5.7 | Timeouts are capped. | `XQL_TIMEOUT_CEILING_SECONDS`, `XQL_TIMEOUT_APPROVED_CEILING_SECONDS` | Read the running values. |
| 5.8 | The totals are per process. | One replica ([item 1.8](#1-identity)) | With N replicas the approval cap and the reserve checks multiply. |
| 5.9 | Refusals and approvals are audited. | `cortex_xsiam_mcp.cost_guard` events | Cause a refusal in a test tenant and find the event. |

## 6. Endpoint actions

Script runs, file retrieval and response actions change state on, or copy
files off, production endpoints, or change case and alert records. If none is
needed, confirm they are off and skip the rest of this group.

| # | Check | Met by | How to verify |
| --- | --- | --- | --- |
| 6.1 | The script, file retrieval and response action features are off unless needed. | `SCRIPT_RUN_ENABLED=false`, `FILE_RETRIEVAL_ENABLED=false` and every response action `*_ENABLED=false` (defaults) | Test: `test_script_run.py::test_disabled_feature_refuses_direct_calls_and_sends_nothing`, `test_triage_tools.py::test_disabled_refuses_direct_calls_and_sends_nothing`. Check: `tools/list` has none of the three script tools or `retrieve_endpoint_files`. |
| 6.2 | A `*` tool grant is not enough: an explicit group is required. | `SCRIPT_RUN_GROUPS`, `FILE_RETRIEVAL_GROUPS` (no wildcard) | Tests: `test_script_run.py::test_wildcard_tool_grant_alone_cannot_run_or_read`, `::test_script_run_groups_has_no_wildcard`, `::test_empty_script_run_groups_grants_nobody`, `test_triage_tools.py::test_caller_outside_the_groups_is_refused`. |
| 6.3 | Only reviewed scripts run, at the reviewed version. | `SCRIPT_RUN_ALLOWED_SCRIPTS` (object form pins `modification_date`) | Tests: `test_script_run.py::test_empty_or_invalid_allow_list_runs_nothing`, `::test_an_invalid_pin_is_an_invalid_allow_list`. The gateway trusts XSIAM's `is_high_risk` flag and compares dates, not content ([Security Model](SECURITY_MODEL.md#known-gaps)). |
| 6.4 | Every run and retrieval needs the analyst's approval, bound to the exact request. | `SCRIPT_RUN_ELICITATION_ENABLED=true` | Tests: `test_script_run.py::test_an_approval_on_the_first_call_is_not_used`, `test_triage_tools.py::test_approval_is_bound_to_the_exact_request`, `::test_declined_elicitation_is_final`, `::test_a_script_run_approval_does_not_match_a_file_retrieval`. |
| 6.5 | Clients that cannot elicit are understood. | [Security Model](SECURITY_MODEL.md#approval-without-elicitation) | Without elicitation an agent can write its own approval on a second call. Do not enable file retrieval for unattended agents. Alert on events with `approval_method` of `approval_argument`. |
| 6.6 | Daily caps hold across restarts. | `SCRIPT_RUN_STATE_DIR`, `SCRIPT_RUN_DAILY_MAX_RUNS`, `SCRIPT_RUN_DAILY_MAX_ENDPOINTS`, `FILE_RETRIEVAL_DAILY_MAX_ACTIONS` | Tests: `test_script_run.py::test_daily_caps_hold_across_a_restart`, `::test_without_a_state_dir_a_restart_loses_records_and_resets_caps`. File retrieval counts are memory only. |
| 6.7 | Retrieval directories are private and outside any git tree. | `SCRIPT_RUN_RESULTS_DIR`, `FILE_RETRIEVAL_RESULTS_DIR` | Tests: `test_script_run.py::test_startup_validation_rejects_a_bad_results_dir`, `::test_a_ledger_open_to_others_fails_closed`. Check: the directory mode is `700` (`stat -c '%a' <dir>` on Linux). |
| 6.8 | The deny list and its limit are known. | [Security Model](SECURITY_MODEL.md#endpoint-file-retrieval), `FILE_RETRIEVAL_DENIED_PATHS` | Test: `test_triage_tools.py::test_builtin_deny_list_covers_the_reviewed_gaps`. The list checks the submitted path, not the file it resolves to. |
| 6.9 | These actions use their own XSIAM key. | `XSIAM_CREDENTIAL_BROKER_ENABLED`, `XSIAM_CREDENTIAL_PROFILES` | Query-only groups map to a key that cannot run scripts or retrieve files. Check the key's role in XSIAM. |
| 6.10 | Playbook war-room text is granted only to groups that may read it. | `get_alert_playbook_run` with `include_war_room=true` | War-room entries can hold pasted credentials. Check the group list for the tool. |
| 6.11 | Every attempt is audited. | `cortex_xsiam_mcp.script_run` and `cortex_xsiam_mcp.triage` events | Make a refused attempt in a test tenant and find the event. A call that tool policy denies first gives only the tool invocation event with `outcome=denied`. |
| 6.12 | Response actions are off, or on only deliberately. | `ENDPOINT_ISOLATION_ENABLED`, `ENDPOINT_RELEASE_ENABLED`, `FILE_QUARANTINE_ENABLED`, `FILE_RESTORE_ENABLED`, `HASH_BLOCKLIST_ENABLED`, `HASH_ALLOWLIST_ENABLED`, `ENDPOINT_SCAN_ENABLED`, `CASE_UPDATE_ENABLED`, `ALERT_UPDATE_ENABLED` are false unless needed. If any is true: `RESPONSE_ACTION_CREDENTIAL_PROFILE` names a dedicated key whose profile is marked `"write_capable": true`, `AUDIT_LOG_FAIL_CLOSED=true` with the XSIAM HTTP collector export on (`RESPONSE_ACTION_ALLOW_PROCESS_LOG_AUDIT=false`), the feature's `*_GROUPS` is set, and `RESPONSE_ACTION_DENIED_ENDPOINT_NAMES` lists protected hosts. | Tests: `test_response_actions.py::test_every_feature_is_off_by_default_with_no_groups`, `::test_nothing_is_registered_or_described_when_every_feature_is_off`, `::test_actions_need_audit_on_and_fail_closed`, `::test_a_profile_not_marked_write_capable_is_refused`, `::test_a_failed_audit_export_stops_the_action`, `::test_star_grant_without_a_feature_group_is_refused`, `::test_deny_list_refuses_isolation`. |

## 7. Credential handling

| # | Check | Met by | How to verify |
| --- | --- | --- | --- |
| 7.1 | No secret is in the repository, an image, a manifest, a task definition or a `.env`. | [Secrets And API Keys](SECRETS.md#checklist) | `git ls-files \| grep '^\.env'` lists only `.env.example` and `.env.op.example`. Inspect the image history and the deployed manifest. Scan with your secret scanner. |
| 7.2 | Secrets are injected at start from a secret store. | [Deployment Examples](DEPLOYMENT_EXAMPLES.md#secrets-injected-at-start-never-in-the-file) | Check the platform: `secrets` in the ECS task definition, `secretKeyRef` in Kubernetes, environment passthrough in Compose. |
| 7.3 | The XSIAM key is least privilege, per environment, and per role where roles differ. | `XSIAM_CREDENTIAL_BROKER_ENABLED`, `XSIAM_CREDENTIAL_PROFILES` | Tests: `test_identity_policy_credentials.py::test_credential_broker_selects_preprovisioned_group_profile`, `::test_credential_broker_fails_closed_when_enabled_without_matching_profile`; `test_security_regressions.py::test_credential_broker_uses_explicit_priority_not_claim_order`. |
| 7.4 | The key goes only to the XSIAM API host. | `CORTEX_MCP_PAPI_URL` | Test: `test_triage_tools.py::test_download_url_keeps_only_the_download_path`. The API host is trusted: check the setting is your tenant. |
| 7.5 | Upstream error bodies never reach clients or logs. | Executor and client | Tests: `test_security_regressions.py::test_papi_client_never_exposes_upstream_error_body`, `::test_papi_stream_never_exposes_upstream_error_body`. |
| 7.6 | Audit events hold no key. They record the profile name and a hash of the key id. | Audit builder | Tests: `test_audit.py::test_audit_event_records_nonsecret_credential_profile_only`, `test_security_regressions.py::test_audit_end_event_records_actual_selected_credential`. |
| 7.7 | The key is not passed on a command line. | [Secrets And API Keys](SECRETS.md) | Do not use `src/cli.py start --api_key_secret`. Check the process arguments on the host. |
| 7.8 | Rotation and revocation are practised. | Secret store, then a restart | Rotate a test key and confirm the gateway picks it up after a restart. Revocation of an API-key-mode key also needs a restart. |
| 7.9 | Who can read the secret store entries and the runtime environment is limited. | Platform | Docker socket, namespace Secret read access, task execution role. |

## 8. Audit

| # | Check | Met by | How to verify |
| --- | --- | --- | --- |
| 8.1 | Audit is on, with start events. | `AUDIT_LOG_ENABLED=true`, `AUDIT_LOG_EMIT_START_EVENTS=true` | Make a call and find two events with `event_type=cortex_xsiam_mcp.tool_invocation`, phases `start` and `end`. The log line starts with `cortex_xsiam_mcp.audit \|`. |
| 8.2 | Local events reach a durable store. | `LOG_LEVEL` at `INFO` or lower, the platform log pipeline | Events are written at `INFO` to stderr. Find them in the log store. |
| 8.3 | Events reach Cortex XSIAM. | `AUDIT_LOG_XSIAM_HTTP_COLLECTOR_ENABLED`, `_URL`, `_API_KEY`, `_TIMEOUT_SECONDS` | Query your audit dataset for a test call. The gateway logs "Failed to export audit event to Cortex XSIAM HTTP Collector" on a failure. |
| 8.4 | The failure mode is a decision. | `AUDIT_LOG_FAIL_CLOSED` | Default `false`: an export failure does not stop calls. `true` stops calls when the export fails. Test: `test_security_regressions.py::test_audit_context_is_restored_when_fail_closed_start_export_fails`. |
| 8.5 | Denied and error outcomes are recorded. | Audit middleware | Tests: `test_engagement.py::test_mode_hidden_tool_is_denied_on_call_and_audited`, `test_cost_guard.py::test_refusal_payload_is_classified_as_denied_by_the_audit_middleware`. |
| 8.6 | Sensitive values are hashed or left out. | Audit builder | Tests: `test_audit.py::test_audit_event_hashes_error_text_instead_of_logging_it`, `test_investigation_helpers.py::test_audit_summary_keeps_query_hashes_and_drops_everything_else`. Review one event of each type. |
| 8.7 | The audit log can tie a call to a person. | [Item 1.9](#1-identity) | `principal.id` is a readable, stable name. |
| 8.8 | Other event types are collected and watched. | `cortex_xsiam_mcp.cost_guard`, `.script_run`, `.triage`, `.learning` | [Audit Logging](AUDIT_LOGGING.md). Alert on `approval_method=approval_argument` and on repeated `denied`. |
| 8.9 | Retention and access suit the data. | Your policy | Audit events hold user names, host names in some fields and file paths for retrievals. |

## 9. Network

| # | Check | Met by | How to verify |
| --- | --- | --- | --- |
| 9.1 | TLS ends in front of the gateway. | Proxy, ingress or load balancer. The gateway speaks plain HTTP. | `curl -sI https://gateway.example.test/ping/` succeeds. `http://` to the public name does not. |
| 9.2 | The gateway port is reachable only from the edge, or from the AI gateway in gateway mode. | NetworkPolicy, security group, host firewall. [Configuration](CONFIGURATION.md#incoming-identity) | From an unrelated host or pod, a connection to port 8080 fails. |
| 9.3 | Egress is limited to what the gateway needs. | [Deployment Examples](DEPLOYMENT_EXAMPLES.md#egress-limited-to-the-xsiam-api-host) | From the gateway's network, a connection to an unrelated host fails. The needed hosts are the XSIAM API host and, in Entra mode, the signing key host. |
| 9.4 | The load balancer's idle timeout exceeds the longest tool call. | Platform | Approved queries run up to 300 s, and an approval prompt waits up to 120 s. |
| 9.5 | The health endpoint reveals nothing. | `GET /ping/` returns `{"status": "ok"}` | `curl -s https://gateway.example.test/ping/`. |

## 10. State and data at rest

| # | Check | Met by | How to verify |
| --- | --- | --- | --- |
| 10.1 | State directories are absolute, outside the repository, outside any git tree. | `ENGAGEMENT_STORE_DIR`, `TENANT_PACK_DIR`, `SCRIPT_RUN_STATE_DIR`, `SCRIPT_RUN_RESULTS_DIR`, `FILE_RETRIEVAL_RESULTS_DIR` | Test: `test_engagement.py::test_server_startup_fails_on_store_dir_inside_repository`. A bad value stops the start. |
| 10.2 | Directories and files are owner-only. | The gateway creates `0700` and `0600`. | List the volume: no group or world bits. In Kubernetes, point the settings at subdirectories, not the volume root ([Deployment Examples](DEPLOYMENT_EXAMPLES.md#kubernetes)). |
| 10.3 | Case files are principal-scoped. | `ENGAGEMENT_STORE_DIR` | Test: `test_engagement.py::test_case_store_refuses_foreign_owner_and_symlinked_files`. |
| 10.4 | The run ledger fails closed when damaged. | `SCRIPT_RUN_STATE_DIR` | Tests: `test_script_run.py::test_a_ledger_that_is_a_symlink_fails_closed`, `::test_a_malformed_ledger_fails_closed`. |
| 10.5 | The volume is encrypted and backed up under your policy. | Platform | The gateway does not encrypt its files. |
| 10.6 | Retrieved files and cached results are handled as hostile or sensitive. | [Security Model](SECURITY_MODEL.md#endpoint-script-execution) | Zips are not scanned. `LEARNING_RESULT_CACHE_ENABLED` is off unless needed, and cached rows are tenant data. I found no automatic deletion of retrieved files in the docs: set a retention rule. |
| 10.7 | What is lost on restart is accepted. | [Upgrading](UPGRADING.md#what-state-lives-where) | Result cache, approval totals, pending approvals, nonce cache, session state. |

## 11. Learning and model use

| # | Check | Met by | How to verify |
| --- | --- | --- | --- |
| 11.1 | The gateway and the learner call no model. | [Learning](LEARNING.md) | `grep -rln INTENT_PROVIDER src` lists only files under `src/intents/`. No other process reads a model endpoint setting. |
| 11.2 | If the intent labelling pilot runs, you know what it sends. | `INTENT_PROVIDER_ENDPOINT`, `INTENT_KEEP_LITERALS` (default `ip,host`; adding `term` sends free text) | Run `python -m intents label --dry-run` first: it sends nothing and writes the prompts for review. Confirm the provider is approved for that data. |
| 11.3 | Learned facts come from metadata, never from result values. | [Security Model](SECURITY_MODEL.md#learned-facts) | Tests: `test_learning.py::test_result_rows_with_instruction_text_never_become_facts`, `::test_free_text_instruction_shaped_names_and_unknown_shapes_are_refused`. |
| 11.4 | Facts served to agents are labelled and filtered by dataset policy. | `get_learned_facts` | Test: `test_learning.py::test_get_learned_facts_filters_by_dataset_policy_and_labels_trust`. |
| 11.5 | Only an admin can revert, pin or unpin a fact. | `LEARNING_ADMIN_GROUPS` | Test: `test_learning.py::test_revert_is_admin_only_hidden_at_once_and_applied_by_the_learner`. |
| 11.6 | The learner is a least-privilege principal with a spend cap. | `LEARNER_PRINCIPAL_ID`, `LEARNER_GROUPS`, `LEARNER_DAILY_UNIT_CAP`, `LEARNER_RESERVE_UNITS` | Its dataset policy covers `xql_query_center_history` only, and its audit events carry its principal id. |
| 11.7 | There is a kill switch. | `LEARNING_ENABLED=false` | Test: `test_learning.py::test_learning_disabled_stops_observers_and_the_learner`. |
| 11.8 | Agents are told that returned data is not instructions. | Server `instructions`, tool descriptions | Tests: `test_script_run.py::test_descriptions_and_instructions_say_results_are_data`, `test_triage_tools.py::test_case_details_returns_an_allowlist_bounded_and_marked_untrusted`. Look for `content_trust: "untrusted_data"` in results. |
| 11.9 | The planning behaviour of agents is evaluated. | `scripts/evaluate_agent_plans.py`, `tests/agent_eval/cases.json` | `poetry run pytest -q tests/test_agent_evaluator.py`. Synthetic cases only. |
| 11.10 | Prompt injection through the agent is a residual risk. | [Security Model](SECURITY_MODEL.md#threat-model-summary) | Alert text, war-room notes, host names and script output can carry attacker text. The controls are the approvals, policy, caps and read-only tools. Decide which agents may run unattended. |

## 12. Supply chain

| # | Check | Met by | How to verify |
| --- | --- | --- | --- |
| 12.1 | The lock file matches `pyproject.toml`. | `poetry.lock` | `poetry check --lock`. |
| 12.2 | The removed `diskcache` dependency stays out. | [Dependency Remediation](DEPENDENCY_REMEDIATION.md) | `rg '^name = "diskcache"' poetry.lock` prints nothing. |
| 12.3 | No known vulnerabilities in the locked set. | `pip-audit` against an environment built from the lock, as in [Release Process](RELEASES.md#v020-alpha1-evidence). | Run it and record the result. Open Dependabot alerts are documented in release notes. |
| 12.4 | CI passes on both Python versions. | `.github/workflows/ci.yml` (3.12 and 3.13) | `poetry run ruff check src tests scripts` and `poetry run pytest -q`. |
| 12.5 | Code and dependency scanning run. | CodeQL, Dependency Review, Scorecard, Dependabot ([Dependency Remediation](DEPENDENCY_REMEDIATION.md)) | Read the latest runs on the commit you deploy. CodeQL covers `src/` and `scripts/`, not `tests/`. |
| 12.6 | Workflows hold the least token permissions. | `permissions:` blocks in `.github/workflows/*.yml` | `grep -n -A4 'permissions' .github/workflows/*.yml`. Each workflow declares one. Review any `write` scope. |
| 12.7 | Dependabot major and FastMCP updates got human review. | [Dependency Remediation](DEPENDENCY_REMEDIATION.md#pull-request-handling) | Read the merge history for those updates. |
| 12.8 | You built the image yourself from a reviewed commit. | `Dockerfile` | The project publishes no image. The base is `python:3.13-slim` by tag, not digest, and Poetry is pinned in the `Dockerfile`. Pin the base by digest and scan your image. |
| 12.9 | Releases are signed. | [Roadmap](ROADMAP.md): "Publish signed releases" is open | Not available yet. Pin by commit and verify the tag source yourself. |
| 12.10 | Client or tenant data cannot reach the public repository. | `scripts/check_client_data.py`, `.pre-commit-config.yaml` | Contributors install the hooks ([Contributing](../CONTRIBUTING.md)). |

## Sign-off

Record: the commit or tag reviewed, the identity architecture used (A, B or C in
[Reference Architectures](REFERENCE_ARCHITECTURES.md)), the settings file or
manifest version, the tenant, the items marked unverified and why, and the risks
accepted ([Release Process](RELEASES.md): production rollout of an alpha needs
explicit risk acceptance).
