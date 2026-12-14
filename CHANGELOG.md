# Changelog

This project follows a lightweight changelog format until stable releases begin.

## Unreleased

- Added a Claude Code plugin marketplace at the repository root, `.claude-plugin/marketplace.json`
  (`cortex-xsiam-mcp-gateway`), so `claude plugin marketplace add <owner>/<repo>` installs the
  `cortex-xsiam-gateway` skill and the optional `cortex-xsiam-gateway-hosted` connection plugin
  without a build; `build_agent_skill.py --check` and the tests check it. See `docs/AGENT_SKILLS.md`.
- Added an agent skills package, `skills/cortex-xsiam-gateway/`
  (agentskills.io format), with a generator, `scripts/build_agent_skill.py`,
  whose build includes a local Claude Code marketplace file and an optional
  connection plugin for a hosted gateway, and tests that hold the skill to the
  tool registry, the refusal rules and the default limits
  (`tests/test_agent_skill_package.py`). `check_client_data.py` gained
  `--paths`, which also checks the members of a zip. See
  `docs/AGENT_SKILLS.md`. No gateway code or default changed, and nothing is
  registered or published.
- Added an example enterprise role policy, `docs/examples/enterprise-role-policy.env`
  (Tier 1, Tier 2 responder, hunter, platform admin, auditor and a service
  principal), a role table in `docs/CONFIGURATION.md`, and
  `tests/test_enterprise_role_policies.py`. The suite loads the example file and
  asserts each role's tools, datasets, raw XQL, script and file retrieval gates,
  engagement-mode narrowing, the no-group and unknown-group cases, the union for
  principals in two roles, and credential profile selection, so a change that
  widens a role fails a test. The example leaves script runs, file retrieval
  and every response action feature off. The suite also builds the server with
  all response actions on and asserts that no role or pair of roles, including
  the `*` role, reaches one without a feature group, and pins that a feature
  group and a `*` grant held through different groups together unlock the tool.
  No policy code or default changed.
- `list_log_datasets`, `find_datasets`, `validate_xql` and the investigation
  helpers now share one per-process cache of the tenant dataset list, so
  repeated calls within its lifetime make one `get_datasets` request.
  `DATASET_LIST_CACHE_TTL_SECONDS` (default `300`, at most `3600`, `0` disables)
  sets its lifetime; at most 16 lists are kept. Entries are keyed by tenant,
  credential profile and a one-way fingerprint of the key used, never by
  principal, so profiles never share a list and a rotated key misses. The
  broker is checked before every lookup, dataset policy still filters per
  principal, and failed or forbidden fetches and empty lists are not cached. A
  reply whose items all lack a dataset name is treated as a failed listing, so
  tools fall back to the policy names.
  `validate_xql` previously kept its own list for an hour keyed by tenant and
  profile; it now uses the shared cache.
- Field-level output redaction (`OUTPUT_REDACTION_POLICY`), off by default: a
  JSON list of `{datasets, fields, exempt_groups}` rules, validated at startup.
  For a principal outside a rule's exempt groups, typed queries and helpers
  return a redacted field as `"[REDACTED]"` and refuse it in a filter, sort,
  group-by, metric, metric alias, time bucket or continuation key; raw-record
  fields are redacted too. Raw XQL and the `validate_xql` probe are refused on
  affected datasets and on queries whose datasets cannot be named;
  `coverage_gap` and the case, issue and alert API tools are refused under a
  matching rule, including the response actions that read a case or alert to
  preview a change (`update_case`, `update_alert`, and `block_hash` or
  `allow_hash` with a `case_id`); `get_cases` is refused under a rule on
  alerts too. Every tool is classified for redaction, and an unclassified
  tool is refused for a principal subject to any rule. Continuation cursors
  bind the redaction policy. Audit events carry an
  `output_redaction` summary of datasets, counts and refusal rules, never values.
- Cost guard fixes found in a full day of use through several stdio gateways on one case:
  - Gateway processes that share a case each measure a query's cost from their
    own last quota reading, so each books the other's spend and the case can
    record more than the tenant used (22.8 units against about 10). This is
    now documented as a known limit under "Measured cost" in
    `docs/CONFIGURATION.md`; it records too much, never too little. An older
    overlapping reply handled after a newer one is left unmeasured and recorded
    at its estimate, never at 0.
  - Raw-record fields are recognised by name on every dataset (`raw_log`,
    `_raw_log`, `_raw_json` and similar, not only `_raw_log`), and on a medium
    or heavy dataset the raw-text penalty grows with the window. A 30-day regex
    on `raw_log` in `cloud_audit_logs` is now heavy (2 to 9 units, approval
    needed) instead of medium (up to 2.5); it measured 7.1.
  - `auth_logs` is heavy, like `xdr_data`: pinned in the default
    `COST_GUARD_DATASET_TIERS` and `very_high` in the catalogue. An
    operator-set tier map is not changed by the new default.
  - A `budget` refusal says which ledger the budget is counted on ("recorded
    on this case across sessions", whenever a case is set and its spend is not
    below the session's, or "recorded on this session") and gives recorded and
    in-flight units separately (`recorded_units`, `inflight_units`). Rule
    values are unchanged.
  - `dataset_health(check_expected=true)` returns `status: "not_configured"`
    with how to configure the list when the mode has no expected sources,
    instead of an empty report.
- Added documentation only: [Deployment Examples](docs/DEPLOYMENT_EXAMPLES.md)
  with untested Docker Compose, Kubernetes and AWS ECS on Fargate examples under
  `docs/examples/deploy/`, an [Upgrading](docs/UPGRADING.md) guide with the
  behaviour changes since `v0.2.0-alpha.1`,
  [Reference Architectures](docs/REFERENCE_ARCHITECTURES.md) for direct Entra,
  an AI gateway and static API keys, and a
  [Security Review Checklist](docs/SECURITY_REVIEW_CHECKLIST.md). No code or
  workflow changed.
- Response action tools, each feature off by default behind its own switch and
  group list, with containment and undo switched separately:
  `isolate_endpoint` (`ENDPOINT_ISOLATION_*`), `unisolate_endpoint`
  (`ENDPOINT_RELEASE_*`), `quarantine_file` (`FILE_QUARANTINE_*`),
  `restore_file` (`FILE_RESTORE_*`), `block_hash` (`HASH_BLOCKLIST_*`),
  `allow_hash` (`HASH_ALLOWLIST_*`), `scan_endpoint` (`ENDPOINT_SCAN_*`),
  `update_case` (`CASE_UPDATE_*`) and `update_alert` (`ALERT_UPDATE_*`), plus
  `get_endpoint_action_status` to follow actions that return an action id.
  Every call needs a `*`-proof group grant, `incident_response` or
  `threat_hunt` mode, a reason and the analyst's approval, within per-call and
  daily caps. Turning any feature on requires `AUDIT_LOG_FAIL_CLOSED=true` and a
  write-capable `RESPONSE_ACTION_CREDENTIAL_PROFILE`; startup fails otherwise.
  Approval previews read endpoints (name, platform, last seen, users, isolation
  state), cases, alerts (name, severity, status, hosts) and, with a `case_id`,
  hash file names and WildFire verdicts. `RESPONSE_ACTION_DENIED_ENDPOINT_NAMES`
  refuses isolation, quarantine and restore on matching endpoints, and
  quarantine refuses paths on the file retrieval deny list. Each write emits a
  `cortex_xsiam_mcp.response_action` audit event before and after the XSIAM
  call. The write tools are refused in `batch` input. The PAPI client now
  reads a 204 reply as `{}`.
- Security: when the client supports elicitation, a cancelled, timed-out or
  failed approval prompt now refuses the request (`approval_cancelled`) for
  endpoint scripts, file retrieval and response actions, instead of falling
  back to a typed `approval` argument the model could write. `batch` input now
  refuses `run_endpoint_script` and `retrieve_endpoint_files`.
- Security: the XQL cost guard follows the same rule. With elicitation
  available, only an accepted prompt approves a query above the threshold; a
  cancelled, timed-out or failed prompt refuses it (`approval_cancelled`) and
  the `approval` argument is ignored (#118).
- Security: response actions now also require the XSIAM HTTP collector audit
  export (`AUDIT_LOG_XSIAM_HTTP_COLLECTOR_ENABLED=true`, URL and key), since
  fail-closed audit can only refuse a call when the export fails. Startup
  fails and calls are refused (`audit_required`) otherwise.
  `RESPONSE_ACTION_ALLOW_PROCESS_LOG_AUDIT=true` (default `false`) accepts
  process-log-only audit with a startup warning (#118).
- Security: the profile named by `RESPONSE_ACTION_CREDENTIAL_PROFILE` must be
  marked `"write_capable": true` in `XSIAM_CREDENTIAL_PROFILES` and match
  exactly one entry; startup fails and calls are refused
  (`credential_unavailable`) otherwise. **Existing deployments with response
  actions on must add the marker** (#118).
- Response action previews now say `not in the XSIAM reply (field ... missing)`
  and log a warning when `asset_names` (alerts) or `file_wildfire_verdict`
  (hash file artifacts) is absent from the reply, so an unconfirmed field
  name that is wrong is visible instead of reading as "none reported" (#118).
- Fix: `block_hash` / `allow_hash` without a `case_id` build the write
  credential before the daily reservation and the `approved` audit event, so a
  credential failure is refused (`credential_unavailable`) without consuming
  the daily count or leaving an `approved` event with no closing event (#118).

- `python -m intents propose`, phase 1 of the AI learner (#99): an operator-run
  command that reads engagement manifests, mined step pairs, replay scores and the
  intent pilot's session signals from the tenant pack, asks the configured provider
  for skill step changes, refuses anything outside a closed schema of allowlisted
  tool and argument names, replays each candidate with `replay_engagement` (no
  XSIAM call) and writes scored candidates with evidence, model, prompt hash and
  expiry to `intents/proposals/<run_id>.json`. Nothing is served or applied, and no
  MCP tool or resource reads the candidates. A candidate passes only when it is no
  worse than the recorded sequence on facts, units and cache misses across at least
  `PROPOSAL_MIN_ENGAGEMENTS` (5) engagements and better by `PROPOSAL_MIN_MARGIN`
  (0.1) on one of them; a step the cache cannot answer counts against it. Model
  calls and prompt size are capped (`PROPOSAL_MAX_MODEL_CALLS`, 2;
  `PROPOSAL_MAX_INPUT_CHARS`, 40000), `--dry-run` writes the prompts and sends
  nothing, and every run, send, candidate and refusal is audited. It refuses
  without calling the model when the result cache is off or too few engagements
  are recorded.
- The intent pilot can call Anthropic Claude on Amazon Bedrock:
  `INTENT_PROVIDER_KIND=bedrock` uses the Converse API in `INTENT_BEDROCK_REGION`
  (default `ap-southeast-2`) with credentials from the default chain, optionally
  through `INTENT_BEDROCK_ROLE_ARN`, assumed on the first call and refreshed before
  it expires. No static key is configured. Only Anthropic Claude model and
  inference profile ids are accepted (for example `au.anthropic.claude-opus-5-5`);
  `max_tokens` (default 4096) and sampling come from `INTENT_PROVIDER_EXTRA_BODY`.
  Errors are reported by AWS error code, and audit events carry the Bedrock host,
  model and prompt hash as before. `chat_completions` stays the default, so
  existing settings are unchanged. Adds the `boto3` dependency. `docs/LEARNING.md`
  describes a nightly ECS scheduled task.
- `query_dataset` aggregates that group by a field which may hold an array
  (`alerts.host_name` and `alerts.user_name`, plus fields discovery recorded as
  arrays), or count, count_distinct, min or max it, now add
  `| alter <field> = to_string(<field>)` after the filters and before `comp`.
  The output column keeps its name, and eq / in filters still compare the
  unconverted field. Grouping alerts by host and user failed upstream before
  this; the converted form has not yet been run against a tenant (#95).
- The mode's `session_budget_units` is now enforced by the cost guard. Spent
  units are the larger of session and case spend plus in-flight estimates. Rule
  `budget` refuses (not approvable) when the budget is used up or the low
  estimate would exceed it; a query whose high estimate would exceed it needs
  approval, so extreme queries still run with approval inside budget and
  reserve. An unreadable session record or case file refuses with rule
  `budget_unknown` instead of switching the budget off. Every query that ran
  records spend: `query_cost`, else the measured quota delta, else the
  estimate's high flagged `units_estimated`. With `ENGAGEMENT_STORE_DIR` set,
  spend is also kept in the principal-scoped case file under a cross-process
  lock, so the budget follows a case across sessions; `get_engagement` returns
  `case_spend` and `budget_basis` beside `session_spend` (#91).
- Learned cost entries are now keyed on the query's seed cost class as well as
  dataset, window and selectivity. A same-shape entry measured by the gateway
  from at least 3 observations may lower an estimate below its seed band (never
  below the measured high); dataset-wide entries still stop at the seed low
  bound, and a heavy or extreme query that needed approval on its seed estimate
  still does. `set_engagement` returns `cost_estimates_notice` once per session,
  and start-up warns, when no tenant pack is configured and estimates are seed
  values. `quota.actual_units_approximate` marks a quota-delta figure (#92).
- Fixed `scripts/check_client_data.py --pre-push` failing with "got no refs on
  stdin" when there is nothing new to push; CONTRIBUTING.md notes that branches
  older than the hook need `dev` merged in before committing.
- Added `get_case_details` and `get_alert_playbook_run` (read-only) and
  `retrieve_endpoint_files` (off by default, group-, mode- and approval-gated,
  results saved privately on the gateway host and described by size and
  SHA-256 only), so triage stays inside the gateway's audit (#100). Paths must
  match the endpoint's platform style, the built-in deny list covers shadow
  backups, SSH host keys, keytabs, developer credentials, Windows key
  containers and the macOS `dslocal` and `/private/etc` forms, and the security
  model states the limit of typed approval without elicitation (#102 review).
- `dataset_health(check_expected=true)` checks the log sources an operator
  expects for the current engagement mode (`DATASET_HEALTH_EXPECTED_SOURCES`)
  and reports each as receiving, stale, no data, missing, unknown or not
  available to the caller. In `incident_response`, `set_engagement` also
  returns `first_steps` naming the helpers the caller may run.
- Added `batch` command: runs a JSON list of tool calls in one process through
  the same middleware, policy, cost guard and audit as MCP calls, with a batch
  id on each audit event. Credentials come from the environment only.
  `--mode` records the engagement as `agent_inferred` unless `--human-chose-mode`
  is given; input is capped while reading, and cost guard and script run audit
  events carry the batch id too.
- `get_engagement` returns `tenant_quota` and every query result's `quota` block
  now carries this gateway process's view of the quota position: remaining units
  (with `remaining_source`, `remaining_age_seconds` and `local_debit_units`, and a
  fixed `quota_view` note that the figures are estimates, not the tenant's exact
  balance), the mode's reserve, this process's units in flight, and usable units,
  plus a fixed `low_quota_warning` below
  `COST_GUARD_LOW_QUOTA_WARNING_UNITS` (by default the highest band's upper bound,
  so it precedes any reserve refusal). `docs/ENGAGEMENT_MODES.md` describes how to
  size the reserve and budgets for incident days (#93).
- The `reserve` refusal for an unknown remaining quota no longer advises
  `get_xql_query_quota` when `COST_GUARD_DAILY_QUOTA_UNITS` is unset, since that
  call cannot clear it; it names a light query or the setting. The gateway warns
  at start-up while the setting is `0`, and `get_xql_query_quota` now records the
  remaining units whenever it can derive them, returning them as
  `quota_position` (#90). Principals allowed `get_engagement` but not
  `get_xql_query_quota` now see these quota figures.
- An incomplete row result is now hard to miss. `query_dataset`,
  `continue_dataset_query` and `search_logs` fetch one row or group past the
  limit, so `has_more` is exact for every typed row and aggregate query, not only
  with continuation. They and `execute_xql_query` (which runs the analyst's query
  as written and flags a result that reaches its own limit) return
  `total_matches` (`eq` exact or `gte` lower bound) and put a fixed
  `incomplete_result_warning` first in a cut result; `has_more_certain` and the
  warning text say whether rows are certainly missing or only may be.
  `entity_activity` adds `samples_has_more` to each dataset's samples (#94).
  Visible limit change: a `query_dataset` page is now capped at 999 rows or
  groups, not 1000, to leave room for the lookahead row.
- Fixed a typed `query_dataset` or `search_logs` call on `alerts` with a
  `contains` filter on `user_name` failing with "XQL query failed" (proven live;
  `host_name` and `group_by` on these fields are not yet proven). The builder now
  writes `contains` and `not_contains` on `alerts.user_name`, `alerts.host_name`
  and any field discovery recorded as an array or object as
  `to_string(<field>) contains ...`, a form correct for a string or an array of
  strings; such a value may not contain a double quote. `regex` and `not_regex`
  on those fields are refused, since on serialised array text they could match
  nothing or everything; equality, `in` and null operators compare the field
  unchanged. More XSIAM type-error wordings now classify as `type_mismatch`
  (#95).
- A `start_xql_query` that certainly never reached XSIAM (connection refused,
  could not be opened, or connect or pool timeout) is now retried once with a
  short backoff (`XQL_START_RETRY_ATTEMPTS`, `XQL_START_RETRY_BACKOFF_SECONDS`).
  The retry for #96 is limited to these pre-submission failures: an HTTP 5xx
  (including 502, 503 and 504), a read or write error, a dropped connection or a
  read timeout can follow a start XSIAM accepted and billed, so retrying it could
  pay for the same query twice. Those, and a failed result poll, return one shape
  in every query tool, `upstream_server_error`, with `upstream_phase`,
  `query_submitted`, `retryable` (true only when nothing was submitted), the
  upstream status and an `error_reference` that the gateway log line and the
  audit event's new `xql_upstream_error` field carry. The message says when the
  query may have been billed and asks the agent to check the quota before
  rerunning. The audit event's new `xql_start_attempts` lists every start
  attempt, a successful one included, and helpers that run queries concurrently
  now record their upstream errors in the audit event too. The helpers return
  that error instead of reporting a dataset as quiet (#96).
- Added a pre-commit guard, `scripts/check_client_data.py`, that blocks client or
  tenant data from commits, commit messages and pushes. Client patterns come
  from a private denylist outside the repository. See `CONTRIBUTING.md`.
- CodeQL no longer analyses `tests/` (`.github/codeql/codeql-config.yml`). The
  tests create group-readable paths and assert on host names in strings on
  purpose, which were reported as findings. `src/` and `scripts/` are analysed
  as before.
- Fixed typed queries failing with an opaque server error when a field is
  named like an XQL stage or operator, for example the `target` field of
  SailPoint events. `query_dataset`, `continue_dataset_query`, `search_logs`,
  `dataset_health`, `coverage_gap`, and the helpers now write such a name in
  backticks in every position: filter, fields, sort, bin, `comp ... by`,
  metric argument, alias, and the continuation seek clause. The list is 52
  words (`XQL_RESERVED_WORDS`), measured against the XSIAM parser and matched
  in any letter case. Result rows keep the bare name. Field names still admit
  no backtick, so a quoted name cannot be closed early. Dataset names are not
  quoted. `validate_xql` does not yet flag a bare reserved word in raw XQL.
- Added `MCP_IDENTITY_AUTH_MODE=api_key`: per-person static client keys for a
  small test group before an identity provider is wired in. `MCP_API_KEYS`
  holds only each key's SHA-256 with the principal and groups it maps to, the
  server refuses to start on a malformed registry, and the mode accepts no
  Entra token or gateway header. See `docs/CONFIGURATION.md`.
- Added endpoint script execution, off by default (`SCRIPT_RUN_ENABLED`):
  `list_endpoint_scripts`, `run_endpoint_script`, and
  `get_endpoint_script_run` run a script from the XSIAM agent script library on
  named endpoints and read the result. A run needs an explicit
  `SCRIPT_RUN_GROUPS` membership on top of the tool policy (a `*` grant is not
  enough), a uid on `SCRIPT_RUN_ALLOWED_SCRIPTS` that XSIAM does not mark high
  risk, an explicit capped list of endpoint ids, `incident_response` or
  `threat_hunt` mode, a stated reason, and the analyst's approval by
  elicitation or a hashed `approval` argument. Runs and endpoints are capped
  per principal per UTC day. Results are served only for runs this process
  started for the same principal, capped and labelled untrusted; retrieved
  files are saved under `SCRIPT_RUN_RESULTS_DIR` and never returned. Every
  attempt emits a `cortex_xsiam_mcp.script_run` audit event. No API that runs
  code supplied in a request is called.
- Endpoint script execution hardening. A typed approval is accepted only for
  the exact request already refused with `approval_required` for the same
  principal, once, within 15 minutes; the audit event carries
  `request_sha256`. The approval prompt and refusal show parameter values and
  each endpoint as name, id, and status. Endpoint ids are resolved in XSIAM
  first (`endpoint_unknown`, `endpoint_lookup_failed`). Every XSIAM call has a
  deadline (`SCRIPT_RUN_API_TIMEOUT_SECONDS`); a submit that never answers is
  reported as outcome unknown and stays counted. `SCRIPT_RUN_ALLOWED_SCRIPTS`
  can pin a script's `modification_date` (`script_changed`). Retrieved-file
  links to an IP literal or `localhost` are refused.
- Added a durable run ledger (`SCRIPT_RUN_STATE_DIR`,
  `SCRIPT_RUN_RECORD_RETENTION_DAYS`): run records and per-principal daily
  counts survive a restart, the run is counted and saved before it is sent, and
  an unusable ledger refuses new runs (`state_unavailable`).
  `get_endpoint_script_run` with no `action_id` lists the caller's own runs.
- Added an intent labelling pilot, `python -m intents`, as its own operator-run
  process under `src/intents/`. `sessions` groups `xql_query_center_history` into
  per-person sessions with measured outcome signals and calls no model. `label`
  sends up to `--max-sessions` sessions to a provider the operator configures, with
  no default vendor or endpoint, and `--dry-run` shows the prompts without sending.
  `review` writes a file a person marks, and reports precision. IP addresses and
  hostnames go to the model as written, per `INTENT_KEEP_LITERALS`; every other
  literal becomes a type token, and `issuer` and its keyed hash are never sent.
  Replies must fit a closed schema. Results are marked inferred, stay in
  `<TENANT_PACK_DIR>/intents/`, and are not served to agents. The gateway and the
  learner still call no model.
- Added engagement modes (`incident_response`, `threat_hunt`, `operations`,
  `unset`) with `set_engagement`, `get_engagement`, `record_fact`, and
  `get_engagement_log`. Scope lists are validated and capped, state is bound to
  the session and principal, and `ENGAGEMENT_STORE_DIR` adds principal-scoped
  case files that are refused inside a git working tree.
- Modes only narrow access: tools hidden by the mode are denied on call and,
  with group-denied tools, removed from `tools/list`.
- Added mode and case id to `MCPContext`, every audit event, and continuation
  cursors (cursor version 2).
- Added the `ENGAGEMENT_MODE_POLICY` per-mode defaults table and
  `get_mode_policy()`, `current_mode()`, and `get_session_spend()` hooks for the
  XQL cost guard.
- Every XQL query now records dataset, window, rows, units, duration, and tool
  in the engagement log.
- Added server `instructions` and mode-specific `get_dataset_query_guidance`.
  The agent infers the mode from the opening request or asks the user one short
  question; `set_engagement` takes a `source` (`human`, `agent_inferred`,
  `header`), and `get_engagement` returns `confirm_with_user` while the mode is
  agent-inferred. `unset` inherits the `operations` defaults, and results carry
  a one-line nudge until an engagement is set. `source` is audited with mode
  and case id.
- Fixed un-awaited FastMCP `ctx.set_state` / `ctx.get_state` calls, so the
  selected credential profile now reaches the audit result; it is now
  request-scoped. Tests use a real FastMCP context or an async fake pinned to
  the FastMCP state API.
- Added the XQL cost guard (`src/usecase/cost_guard.py`) on every query path:
  light-to-extreme estimates with configurable unit bands and dataset tiers,
  approval-threshold, reserve, and long-running-slot refusals with structured
  alternatives, approval by MCP elicitation or a hashed analyst `approval`
  argument with a per-principal daily cap, `cortex_xsiam_mcp.cost_guard` audit
  events, a `quota` block on every result, and a per-principal result cache.
  The approval threshold and reserve come from the engagement mode policy, and
  `session_spent_units` from the engagement session log. Cache, approval
  totals, quota readings, and slot timings are per replica.
- Every query tool now requires a `timeframe`, normalised through
  `QueryTimeframe`; `config timeframe` inside raw XQL is bounded by the same
  maximum. Query timeouts are capped at 120 s, or 300 s with approval.
- Security fix: raw XQL comments are stripped before the terminal-limit check,
  so a `// | limit N` comment can no longer satisfy it, and identifier
  validation no longer accepts a trailing newline.
- Added `validate_xql`: strips comments and checks the terminal limit, dataset
  policy and existence, field names against the discovered schema, `=` on
  enum-backed fields, `contains` on IP address literals, and the timeframe.
  Returns problems with docs links and a `corrected_query` built only by
  deterministic rewrites, the cost guard's estimate, and an optional one-hour
  `| limit 1` probe for principals with the raw-XQL grants. Field discovery and
  the probe go through the cost guard; a refusal is reported, not cached.
- Classified XQL failures: known XSIAM validation messages now return
  `error: "xql_validation"` with a class (`unknown_field`, `unknown_dataset`,
  `syntax_error`, `type_mismatch`, `timeframe_invalid`), a fixed message, and a
  safe field name or position, alongside the existing hash. Other messages stay
  hashed. The audit event records `xql_error_class`.
- `get_xql_help` topics carry a `docs` link to the vendor's documentation site.
  The gateway never fetches it.
- Added tier-1 learning: measured tenant facts (schema, enum-like fields, absent
  fields, cost table, timings, helper usage) in `<TENANT_PACK_DIR>/learned/`,
  derived from queries the gateway already runs, with query-id evidence,
  confidence, expiry, contradiction demotion and a forgery guard.
- Gateway observers only append to a per-process journal; a separate learner
  process (`python -m learner`, run by a timer) is the single writer of fact
  files, audits each run, and runs UTC-scheduled engagement-close, nightly
  (expiry, cost recalibration from the query history as a capped `learner`
  principal) and weekly (digest, replay scoring, step mining) jobs, plus a deploy
  canary.
- Added automatic verification: a fact is labelled `verified` after 5
  confirmations from 3 distinct engagements over 7 days with no contradiction
  (all settings); one contradiction drops it back to `learned`.
- Added `python -m learner backfill --days N --max-units X`, run once by an
  operator, which reads older queries from `xql_query_center_history` into cost
  and absent-field facts with the source class `query_history_backfill`. It is
  resumable, never selects `issuer`, and keeps query text in memory. Its facts
  never count towards verification, leave live facts alone, and can raise a cost
  guard estimate but not lower it. It calls no model.
- Nightly recalibration now keeps a sample's quota delta when the history reports
  zero units, because zero there is not a measurement. Confirmed against a live
  tenant that `execution_id` in the history equals the public API's query id.
- Added `get_learned_facts`, the `tenant://learned/{kind}` resource,
  `learning_digest`, admin-only `revert_learned` (revert, pin, unpin), and the
  `LEARNING_ENABLED` kill switch for both processes.
- Added the tier-2 replay foundation: an opt-in bounded per-case result cache and
  `replay_engagement`, plus a synthetic IOC-flood triage agent-evaluation case.
- For the learner, the executor also tags an unknown-field failure with
  `error_class` and `unknown_field`, only when the field already appears in the
  submitted query.
- The cost guard reads the learned cost table before its seed band, floored at
  the band's low bound, and the learning observers run after the cost guard and
  query telemetry; refused queries and cache hits are not observed.
- `xql_query_center_history` is seeded as a light dataset in
  `COST_GUARD_DATASET_TIERS`, so the learner's nightly recalibration query
  stays under the default approval threshold.
- Fixed the learner's nightly cost recalibration failing with `TypeError` on a
  live tenant: its request context now has FastMCP's async `get_state` and
  `set_state(..., serializable=...)`, which `get_fetcher` has needed since
  engagement modes landed.
- Added `coverage_gap`, which counts and lists hosts present in a reference
  inventory and absent from a target inventory using one server-generated
  anti-join built only from validated catalogue identifiers, with both datasets
  policy checked. Added the authored `host_filter` catalogue attribute.
- Added `threat_intel_lookup`, which resolves one indicator to its verdict and
  related malware families and threat actors using sequential typed queries,
  without returning free-text threat intelligence fields.
- Added `value_type: enum` for typed filters so enum fields such as endpoint
  `event_type` can be filtered; member names are validated as bare uppercase
  identifiers.
- Added `get_xql_help` topics `enum_fields`, `field_types`, `ingestion_health`,
  and `helpers`.
- Added `dataset_health`, a bounded arrival, schema, and sample check for one
  data source, as the alternative to unfiltered dataset dumps.
- Added `entity_activity`, which summarizes recent activity for one user,
  computer, IP address, or cloud resource across allowed catalogued datasets
  with one bounded aggregate per dataset and capped samples. Identity sources
  are now read concurrently, and the helper query budget reserves slots before
  each query so concurrent work cannot exceed it.
- Corrected the built-in catalogue: in firewall session datasets the log source
  name is the reporting firewall, not the subject host.
- Added question-shaped investigation helpers: `resolve_entity` links a host,
  user, or IP address to the others it is known by; `firewall_traffic` and
  `firewall_verdict` answer traffic and blocking questions with aggregate-first
  typed plans. Helpers select datasets from the catalogue under dataset policy,
  verify fields against the live schema, and enforce a per-call query budget.
- Audit events now record `helper_queries` (dataset, purpose, query hash, query
  id, row count) for tools that choose datasets server-side.
- Added the `identity_source` catalogue flag.
- Added an authored dataset catalogue and the `find_datasets` tool so agents can
  select datasets by topic, domain, or entity type instead of guessing from
  names. Dataset policy is applied before catalogue lookup, catalogue text is
  authored content only, and field names are candidates that helpers verify
  against discovered fields.
- Added `DATASET_CATALOGUE_OVERLAY_PATH` for operator-authored, out-of-repo
  descriptions of site-specific datasets; an invalid overlay fails startup.
- Added `offset` paging and `next_offset` to `list_log_datasets` so tenants with
  more datasets than the response cap can be listed completely.
- The investigation helpers run under the XQL cost guard: every helper query
  carries the helper's tool name, a refusal is returned as the helper's result
  with the estimate, alternatives and the provenance of the queries already
  run, and each helper accepts the `approval` argument. `threat_intel_lookup`
  takes `window_days` (default 30) because every query needs a timeframe.
- Cost guard: an early-exit sample now scores its tier and window points minus
  two instead of its tier points minus one, so a short-window field-discovery
  sample of a heavy dataset is light and runs below the approval threshold.
  Before this, `discover_log_fields` and the `validate_xql` field check were
  refused for `xdr_data` in operations mode, and validation passed queries that
  named fields the dataset does not have.
- Added [Secrets And API Keys](docs/SECRETS.md): 1Password CLI, macOS Keychain
  and Windows SecretStore examples that inject the XSIAM key at start after a
  person approves, plus `.env.op.example`. `.env.example`, the README and the
  configuration and testing docs no longer put secrets in `.env`.
- Cost guard: refitted the score and the default unit bands to 880 queries with
  recorded compute units. A positive equality on a host key or on a field in the
  new `COST_GUARD_PARTITION_FIELDS` (default `event_type`) now takes window
  points off a heavy dataset instead of saving one point, pattern matching adds
  cost only to an un-narrowed multi-day scan of a heavy dataset, and the
  `medium` tier scores 1 point, down from 2. Un-narrowed scans of a heavy
  dataset over more than a day score as before. Default bands are now
  `{"light":[0.001,0.5],"medium":[0.05,2.5],"heavy":[2,9],"extreme":[5,32]}`.
- Cost guard: the narrowing credit needs a comparison with literals (a field
  compared with itself, another field or a function result earns nothing; a
  host list is capped at 20 values and a partition list at two), and every
  pipeline that reads a heavy dataset must carry its own filter, so a filter on
  one side of a join no longer narrows the other side. The filter must run on
  the dataset's own rows and fields: one that follows an aggregation, a join, a
  sort, a limit or a reassignment of the field earns nothing, and neither does
  a comparison under an enclosing `not`.
- Cost guard: an exact dataset name in `COST_GUARD_DATASET_TIERS` now pins the
  tier ahead of the catalogue volume, as the catalogue comment always said it
  would; globs stay a fallback. The default map pins the firewall traffic, URL
  and cloud flow log datasets to `medium`, and its existing `light` pin for
  `xql_query_center_history` now takes effect.
- Field discovery samples one day first and widens to seven days only when the day
  returns no rows, in `validate_xql`, the investigation helpers and `dataset_health`.
  With the early-exit sample scoring change (#68), discovery on a heavy dataset such as
  `xdr_data` starts from a light estimate and is normally below every mode's
  approval threshold, though both samples stay subject to every cost guard check;
  before, the fixed seven-day sample
  was rated medium and refused in operations mode, so `validate_xql` skipped its
  field check there. An idle dataset now costs two cheap samples instead of one.
  A sample the cost guard refuses, on either window, ends the helper or
  `dataset_health` call with that refusal, and a sample that fails reports the
  dataset as `unknown`, so an unverified dataset is never reported as empty.

## 0.2.0-alpha.1 - 2026-07-10

- Added `query_dataset` with typed row projection, filters, aggregates, top-N,
  and time-bucketed trends for security and non-security datasets.
- Added encrypted principal/group/policy-bound keyset continuation with XSIAM
  timestamp conversion and policy rechecks.
- Added server-side output projection, row/field/cell/byte/timeframe limits,
  timeout-bounded polling, and a four-query concurrency ceiling.
- Upgraded to FastMCP 3.4.4 and removed the FastMCP 2.x transitive `diskcache`
  path from the lockfile.
- Regenerated the dependency lock within declared constraints and verified the
  full suite on active Python 3.12 and a fresh Python 3.13 environment.
- Added trusted-gateway nonce replay prevention and deterministic credential
  profile priority.
- Made gateway replay-cache saturation fail closed, clamped terminal raw-XQL
  limits before submission, and preserved continuation lookahead at XSIAM's
  result ceiling.
- Removed upstream PAPI response bodies and XQL failure details from exceptions,
  logs, and tool responses so rejected queries and sensitive literals cannot be
  echoed through MCP errors.
- Fixed OpenAPI-generated tools to resolve role-scoped XSIAM credentials per
  request and audit the credential actually selected.
- Added MCP-schema, executor, security-regression, opt-in live XSIAM, and blind
  Codex agent-planning tests.
- Validated dynamic field discovery, non-security rows and aggregates,
  time-bucketed trends, and timestamp keyset continuation against a locally
  configured XSIAM service without persisting tenant data or result values.
- Reworked agent guidance around progressive field discovery, aggregate-first
  answers, typed operators, raw-XQL fallback, and cursor-only continuation.

- Added compact agent log-search guidance, allowed dataset discovery, and
  XQL-backed field discovery tools for LLM agents.
- Removed the server-side `natural_language_query` log-search path in favor of
  Claude Code/Codex structured MCP calls.
- Added Claude Code/Codex log-search workflow tests for dataset discovery,
  field discovery, structured dry runs, denied datasets, and raw-XQL
  authorization.
- Added Entra JWT validation for HTTP transport.
- Added optional HMAC-signed trusted gateway identity forwarding for Portkey,
  LiteLLM, and similar gateways.
- Added tool-level policy middleware for every MCP tool invocation.
- Added XSIAM credential broker support for pre-provisioned role/group-scoped
  API key profiles.
- Added enterprise-first README with deployment diagrams, alpha limitations,
  and comparison with the current Palo Alto Cortex MCP deployment model.
- Added framework-level audit middleware for every MCP tool invocation.
- Added optional Cortex XSIAM HTTP Log Collector export for audit events.
- Restricted `execute_xql_query` to configured privileged groups.
- Added dependency remediation, release process, enterprise deployment, audit,
  and AI review documentation.
- Added review configuration scaffolding for Codex, Claude, CodeRabbit, and
  GitHub Copilot.
- Added Dependabot auto-merge and release workflows.

## 0.1.0-alpha.1 - 2026-07-09

- Created public fork hardening track for Cortex XSIAM MCP Gateway.
- Added `search_logs` with raw XQL, structured filters, and conservative
  natural-language translation.
- Added dataset policy enforcement for `search_logs`.
- Added XQL quota helper.
- Added project documentation, security policy, governance, and GitHub workflows.
- Added Python version constraint for Python 3.12 and 3.13.
- Added explicit `pydantic-settings` dependency.
