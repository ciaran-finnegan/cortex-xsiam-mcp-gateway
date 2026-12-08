# Audit Logging

## Status

Audit logging is implemented as FastMCP middleware. Every MCP tool invocation
emits structured JSON audit events at the tool boundary, including imported
OpenAPI tools.

The audit layer records activity; it does not replace authorization. Tool-level
authorization is enforced separately by `TOOL_ACCESS_POLICY`.

## Event Model

Events use `event_type=cortex_xsiam_mcp.tool_invocation` and schema version
`1.0`.

Important fields:

| Field | Description |
| --- | --- |
| `event_id` | Unique event identifier. |
| `timestamp` | UTC event timestamp. |
| `phase` | `start` or `end`. |
| `outcome` | `started`, `success`, `denied`, or `error`. |
| `tool` | MCP tool name. |
| `principal.id` | Human or service principal known to the server. |
| `principal.groups` | Groups/app roles known to the server. |
| `engagement.mode` | Engagement mode in effect: `incident_response`, `threat_hunt`, `operations`, or `unset`. The end event of `set_engagement` records the new mode. |
| `engagement.case_id` | Validated case id of the engagement, or `null`. |
| `engagement.source` | Who chose the mode: `human`, `agent_inferred`, or `header`; `null` while unset. Caller-declared provenance, not used for authorization. |
| `request.argument_names` | Names of supplied tool arguments. |
| `request.argument_hash` | SHA-256 hash of the redacted argument object. |
| `request.dataset` | Dataset when present. |
| `request.query_sha256` | SHA-256 hash of raw XQL when present. |
| `xsiam.profile_name` | Configured nonsecret name of the XSIAM credential profile selected for the request. |
| `xsiam.matched_group` | Verified group that selected the credential profile, when profile brokering is enabled. |
| `request.engagement_mode`, `request.engagement_source`, `request.scope_counts` | `set_engagement` mode, source, and scope list sizes. Scope values and notes are never logged. |
| `request.fact_key`, `request.evidence_query_id` | `record_fact` key and evidence query; the fact value is never logged. |
| `result.previous_mode` | Mode before a `set_engagement` call. |
| `result.xsiam_credential_profile` | Credential profile selected during this request only. |
| `error.message_sha256` | SHA-256 of exception text; raw exception messages are not emitted. |
| `xql_error_class` | Class of the last failed XQL query in the call: `unknown_field`, `unknown_dataset`, `syntax_error`, `type_mismatch`, `timeframe_invalid`, `upstream_server_error`, or `unclassified`. Absent when no query failed. See [XQL Validation](XQL_VALIDATION.md). |
| `xql_upstream_error` | For `upstream_server_error`: `status` (the HTTP status, or null for a transport failure), `attempts` (start requests sent), `phase` (`start` or `poll`), `submitted` (`no` when the start never reached XSIAM, `maybe` when it may have started a billed query, `yes` for a failed result poll), and `reference`, the id the gateway log line carries. Recorded also when the query ran in a concurrent helper task. Never the upstream response body. |
| `xql_start_attempts` | One entry per `start_xql_query` attempt in the call, successful or not (at most 20): `outcome` (`accepted`, `not_sent`, `server_error`, `transport_error`, `client_error`, `error`) and `status` (HTTP status or null). A start retried after a connection failure shows two entries. Absent when the call started no query. |
| `request.probe` | Whether a `validate_xql` call asked for a probe; `result.executed` records whether it ran. |
| `output_redaction` | Present when output redaction played a part in the call: `applied` (whether any value was replaced), `datasets` (datasets where fields were redacted), `fields_redacted` and `values_redacted` (counts), and `refusals` (each refusal's `rule`, one of `filter`, `sort`, `group_by`, `metric`, `metric_alias`, `time_bucket`, `raw_xql`, `raw_xql_unresolved_dataset`, `generated_query`, `api_records`, `unclassified_tool` or `policy_invalid`, and its `dataset`). Rebuilt through an allowlist; never field names or values. See [Configuration](CONFIGURATION.md#output-redaction). |

Raw XQL is not logged by default because it can contain sensitive indicators,
user identifiers, hostnames, or investigation content.

The end event uses the credential actually selected during the request, not
only the server's fallback credential. It records the profile name, matched
group, and SHA-256 of the API key ID; API key values are never included.

## Learning Events

Changes to the tier-1 learned store use `event_type=cortex_xsiam_mcp.learning`
and schema version `1.0`. The learner process is the only writer of fact files.
It emits one event per run that changes anything or runs a scheduled job, before
committing; under `AUDIT_LOG_FAIL_CLOSED=true` a failed export cancels the run
and the journal is read again next time.

| Field | Description |
| --- | --- |
| `operation` | Learner: `tick`, `nightly`, `weekly`, `backfill`. Gateway: `revert_requested`, `pin_requested`, `unpin_requested`, `read` (resource read). |
| `trigger` | `learner`, `revert_learned`, or `resource`. |
| `principal.id`, `principal.groups` | The learner principal (`LEARNER_PRINCIPAL_ID`), or the admin or reader in the gateway. |
| `actions` | Count of changes per action. |
| `changes[]` | Up to 100 changes: `entry_id`, `kind`, `dataset`, `action` (`learned`, `confirmed`, `promoted`, `demoted`, `verified`, `contradicted`, `pinned`, `unpinned`, `expired`, `reverted`), `fact`, `previous_fact` on a value change, `evidence` query ids, `confirmations`, `contradictions`, `confidence`, `status`, `expires_at`, `verified_at`, `pinned`, `engagements`. Verification and its loss are recorded as `verified` and `demoted` changes. |
| `changes_truncated` | True when more than 100 changes were made. |
| `details` | Learner: the run report (journal records read, engagements processed, jobs and their results), cached results, fact links, and `observed_by`, the principals whose calls produced the observations. Gateway: the entry for a revert request; kind, success and count for a read. |

Each of the learner's queries of `xql_query_center_history`, nightly or for a
backfill, also emits a normal `cortex_xsiam_mcp.tool_invocation` event for the
learner principal. A backfill emits a `learning` event for each day that changed
facts and one for each run, whose `details` hold the range, progress and row
outcomes. Facts are validated short tokens and identifiers; result text, query
text and filter literals never appear in these events. See
[Learning](LEARNING.md).

## Example Event

```json
{
  "schema_version": "1.0",
  "event_type": "cortex_xsiam_mcp.tool_invocation",
  "event_id": "a3a2e8f0-01c0-45cb-80ef-35d1fdfdfc75",
  "timestamp": "2026-07-09T12:00:00.000000+00:00",
  "service": "cortex-xsiam-mcp-gateway",
  "phase": "end",
  "outcome": "success",
  "tool": "query_dataset",
  "transport": "streamable-http",
  "principal": {
    "id": "analyst@example.com",
    "groups": ["Tier1"]
  },
  "engagement": {
    "mode": "incident_response",
    "case_id": "IR-2026-001",
    "source": "human"
  },
  "request": {
    "argument_names": ["dataset", "fields", "filters", "limit", "mode"],
    "argument_hash": "4f0b...",
    "dataset": "xdr_data",
    "limit": 25,
    "filter_count": 2,
    "filter_fields": ["event_type", "severity"]
  },
  "result": {
    "success": true,
    "executed": true,
    "query_id": "123456"
  }
}
```

## Cost Guard Events

The XQL cost guard emits `event_type=cortex_xsiam_mcp.cost_guard` (schema
version `1.0`) for every refusal, approval, and elicitation outcome, in
addition to the tool invocation events. See the cost guard section of
`CONFIGURATION.md` for the rules.

| Field | Description |
| --- | --- |
| `decision` | `refused`, `approved`, or `elicitation`. |
| `outcome` | `denied` or `approved`; for elicitation `accepted`, `declined`, `cancelled`, `timeout`, or `error`. |
| `tool` | Tool that submitted the query. |
| `principal.id`, `principal.groups` | As in tool invocation events. |
| `cost_guard.rule` | Refusal rule: `approval_required`, `approval_declined`, `approval_cancelled`, `approval_cap`, `reserve`, or `long_running_slots`. |
| `cost_guard.mode`, `cost_guard.policy_source` | Engagement mode and whether the threshold came from the mode policy or settings. |
| `cost_guard.estimate_class`, `estimate_low_units`, `estimate_high_units` | Estimate band. |
| `cost_guard.datasets`, `cost_guard.window_ms` | Datasets referenced and the effective window. |
| `cost_guard.remaining_units`, `reserve_units`, `approval_threshold_units` | Quota position at the decision. |
| `cost_guard.query_sha256` | SHA-256 of the submitted XQL. Query text is never included. |
| `cost_guard.approval_method` | `elicitation` or `approval_argument`. |
| `cost_guard.approval_sha256` | SHA-256 of the analyst's approval text. The text itself is never logged. |
| `cost_guard.approval_reason` | `estimate_above_threshold` or `extended_timeout`. |
| `cost_guard.approved_units`, `approved_today_units`, `approval_cap_units` | Units approved, the principal's UTC-day total, and the cap. |

Tool invocation end events also carry `result.quota` (numeric
`estimate_units`, `actual_units`, `debited_units`, `remaining_units`,
`session_spent_units`;
`estimate_class`, `actual_units_source`, `approval_method` from fixed value
sets; `cached` and `approved` booleans) and `result.cost_guard_rule` for a
refusal. A refusal's end event has `outcome=denied`.

## Endpoint script events

The endpoint script tools emit `event_type=cortex_xsiam_mcp.script_run` (schema
version `1.0`) for every attempt, allowed or refused, in addition to the tool
invocation events. See
[Endpoint script execution](SECURITY_MODEL.md#endpoint-script-execution).

| Field | Description |
| --- | --- |
| `decision` | `refused`, `elicitation`, `approved`, `submitted`, `read`, `list`, or `list_runs`. |
| `outcome` | `denied`, `approved`, `success`, or `error`. For `submitted`: `success`, `rejected` (XSIAM refused it, nothing started), `timeout` (no answer before the gateway's deadline), or `unknown` (any other case where the action may be running; `script_run.error_type` says which). For elicitation: `accepted`, `declined`, `cancelled`, `timeout`, or `error`. |
| `tool` | `list_endpoint_scripts`, `run_endpoint_script`, or `get_endpoint_script_run`. |
| `principal.id`, `principal.groups` | As in tool invocation events. |
| `engagement.mode`, `engagement.case_id`, `engagement.source` | Engagement at the decision. |
| `script_run.rule` | Refusal rule, for example `disabled`, `group_required`, `mode`, `script_not_allowed`, `script_changed`, `high_risk_script`, `endpoint_cap`, `endpoint_unknown`, `endpoint_lookup_failed`, `approval_required`, `approval_declined`, `daily_cap`, `state_unavailable`, or `not_owner`. |
| `script_run.request_sha256` | SHA-256 of the script uid, the script's `modification_date` as XSIAM reported it, the sorted endpoint ids, the parameters, the timeout, and the reason. The same value on a refusal and on the approved retry shows the approval was for that request. Set once the script has been read. |
| `script_run.script_uid`, `script_run.script_name`, `script_run.script_modification_date` | Script requested and the modification date XSIAM reported. A malformed uid is logged as `invalid`. |
| `script_run.endpoint_count`, `script_run.endpoint_ids` | Endpoints requested. Only well-formed ids are logged, at most 200. Endpoint names are never logged. |
| `script_run.unknown_endpoint_ids` | Ids XSIAM did not know, on an `endpoint_unknown` refusal. |
| `script_run.error_type` | Exception type for a failed lookup, read, or submit, for example `TimeoutError`. |
| `script_run.record_saved` | False when the action id could not be written to the run ledger. |
| `script_run.parameter_names`, `script_run.parameters_sha256` | Parameter names and a SHA-256 of the canonical JSON of the parameters. Values are never logged. |
| `script_run.reason_sha256` | SHA-256 of the stated reason. |
| `script_run.approval_method` | `elicitation` or `approval_argument`. |
| `script_run.approval_sha256` | SHA-256 of the analyst's approval text. The text itself is never logged. |
| `script_run.action_id`, `script_run.endpoints_started` | XSIAM action id and the endpoint count XSIAM reported. |
| `script_run.foreign_action` | True when a read was served for an action this process did not start. |
| `script_run.file_endpoint_ids`, `files_retrieved`, `file_bytes` | File retrieval requested and saved. |

Script output, returned values, and download links (which carry a download token) are never logged.
Tool invocation end events carry `result.script_run_rule` for a refusal, with
`outcome=denied`.

## Triage events

`get_case_details`, `get_alert_playbook_run` and `retrieve_endpoint_files` emit
`event_type=cortex_xsiam_mcp.triage` (schema version `1.0`), allowed or
refused, in addition to the tool invocation events. A call that the tool policy
middleware denies before the tool runs (no `TOOL_ACCESS_POLICY` grant, feature
off, caller outside `FILE_RETRIEVAL_GROUPS`, or a hidden mode) produces only the
tool invocation event, with `outcome=denied`; filter on both event types to see
every refusal. Endpoint script tools behave the same way. The envelope matches
endpoint script events (`decision`, `outcome`, `tool`, `principal`,
`engagement`).

| Field | Description |
| --- | --- |
| `decision` | `refused`, `read`, `elicitation`, `approved`, `submitted`, `status`, or `download`. |
| `outcome` | `denied`, `approved`, `success`, `error`, `rejected`, or `unknown`; for elicitation as for script runs. |
| `triage.rule` | Refusal rule, for example `disabled`, `group_required`, `mode`, `tool_policy`, `invalid_request`, `path_cap`, `path_denied`, `reason_required`, `results_dir_unavailable`, `daily_cap`, `action_capacity`, `endpoint_unknown`, `approval_required`, `approval_declined`, `approval_cancelled`, or `not_owner`. |
| `triage.case_id`, `alert_count`, `file_artifact_count` | `get_case_details` request and counts. |
| `triage.alert_id`, `include_war_room`, `task_count` | `get_alert_playbook_run` request and counts. |
| `triage.endpoint_id`, `path_count`, `paths` | File retrieval request. `paths` is logged once the paths pass validation and the deny list; a denied path is never logged. |
| `triage.request_sha256`, `reason_sha256`, `approval_method`, `approval_sha256` | As for script runs. Reason and approval text are never logged. |
| `triage.action_id`, `action_status` | XSIAM action id and the endpoint's status. |
| `triage.zip_bytes`, `zip_sha256`, `files[].bytes`, `files[].sha256` | Size and SHA-256 of the saved zip and of each file in it. Written only for an archive whose every member was read and CRC-checked. |
| `triage.error_type` | Exception type of a failed call or download. |

Alert, playbook and war-room text, file names inside the zip, file content, the
download link and credentials are never logged. Tool invocation end events
carry `result.file_retrieval_rule` for a file retrieval refusal.

## Response action events

`isolate_endpoint`, `unisolate_endpoint`, `quarantine_file`, `restore_file`,
`block_hash`, `allow_hash`, `scan_endpoint`, `update_case`, `update_alert` and
`get_endpoint_action_status` emit `event_type=cortex_xsiam_mcp.response_action`
(schema version `1.0`), with the same envelope as triage events. A call the tool
policy middleware denies first produces only the tool invocation event with
`outcome=denied` and `result.response_action_rule`.

Each write that runs emits `decision=approved` immediately before the XSIAM call
and `decision=submitted` after it. If the `approved` event cannot be emitted the
call is not made. Response actions require the XSIAM HTTP collector export,
because only a failed export can stop a call: the process log never refuses a
write. `RESPONSE_ACTION_ALLOW_PROCESS_LOG_AUDIT=true` opts out of that
requirement.

| Field | Description |
| --- | --- |
| `decision` | `refused`, `elicitation`, `approved`, `submitted`, or `status`. |
| `outcome` | `denied`, `approved`, `success`, `rejected`, `partial` (alerts only), `unknown`, or `error`. |
| `response_action.rule` | Refusal rule: `disabled`, `group_required`, `mode`, `tool_policy`, `invalid_request`, `reason_required`, `settings_invalid`, `endpoint_cap`, `hash_cap`, `alert_cap`, `daily_cap`, `endpoint_lookup_failed`, `endpoint_unknown`, `endpoint_platform_unknown`, `endpoint_denied`, `already_in_state`, `isolation_pending`, `isolation_state_unknown`, `case_lookup_failed`, `case_unknown`, `field_not_allowed`, `value_not_allowed`, `approval_required`, `approval_declined`, `approval_cancelled`, `audit_required`, `credential_unavailable`, `path_denied`, `alert_lookup_failed`, `alert_unknown`, or `not_owner`. |
| `response_action.endpoint_ids`, `endpoint_count` | Endpoints named in the request. Endpoint names and users are never logged. |
| `response_action.file_path`, `hashes`, `hash_count` | Quarantine path and SHA-256 hashes. |
| `response_action.case_id`, `alert_ids`, `alert_count`, `fields`, `changes` | Case and alert updates. `changes` holds the allow-listed status and resolve reason and the assignee address. |
| `response_action.comment_sha256`, `comment_chars` | A case or alert comment is logged as a SHA-256 and length only. |
| `response_action.reason`, `reason_sha256` | The stated reason, on one line with hidden characters escaped, at most 500 characters, and its SHA-256. Unlike script runs the reason text is logged, because it is the justification the audit trail needs. |
| `response_action.request_sha256`, `approval_method`, `approval_sha256` | As for script runs. Approval text is never logged. |
| `response_action.action_id`, `action_tool`, `status_counts` | XSIAM action id, and for status reads the originating tool and a count per status. |
| `response_action.alert_outcomes` | Per alert: `updated`, `rejected`, `unknown` or `not_sent`. |
| `response_action.error_type` | Exception type of a failed call. |

XSIAM reply bodies, case names, endpoint names, users and credentials are never
logged.

## Local Structured Logs

Audit events are written through the `cortex_xsiam_mcp.audit` logger as compact
JSON. In container platforms, route stdout/stderr to the platform log pipeline
and retain audit logs according to security policy.

## Cortex XSIAM SIEM Export

Palo Alto documents HTTP Log Collectors for receiving third-party logs in JSON,
Raw, CEF, or LEEF format and sending data to
`https://api-{tenant external URL}/logs/v1/event`.

Recommended setup:

1. In Cortex XSIAM, create an HTTP Log Collector.
2. Configure it for JSON format.
3. Record the collector URL and generated key.
4. Set:

```bash
export AUDIT_LOG_XSIAM_HTTP_COLLECTOR_ENABLED="true"
export AUDIT_LOG_XSIAM_HTTP_COLLECTOR_URL="https://api-your-xsiam-tenant.example/logs/v1/event"
export AUDIT_LOG_XSIAM_HTTP_COLLECTOR_API_KEY="collector-api-key"
```

The exporter sends newline-delimited JSON events. Export failures are logged and
do not block tool execution by default.

## Fail-Closed Mode

Set `AUDIT_LOG_FAIL_CLOSED=true` only when the operations team is ready for tool
calls to fail if audit export fails. This is useful for high-assurance
deployments but can cause outages if the collector or network path is unstable.

## Sensitive Query Logging

`AUDIT_LOG_INCLUDE_QUERY_TEXT=false` by default. Keep it false unless legal,
privacy, and SOC operations explicitly require full query content. Hashes are
usually enough to correlate repeated queries without storing sensitive text.
