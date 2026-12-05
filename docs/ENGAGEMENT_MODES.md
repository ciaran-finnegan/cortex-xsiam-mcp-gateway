# Engagement Modes

An engagement records what an agent session is doing and what it has learned.
It holds a mode, an optional case id, the investigation scope, recorded facts,
and a log of every XQL query the session ran. Agents set scope once instead of
re-sending indicator lists with every query.

The mode is inferred or asked for, never a form the user fills in. The MCP
server sends `instructions` at initialization that tell the agent to set the
engagement before the first query.

## Choosing The Mode

| Opening request | Mode |
| --- | --- |
| An indicator list, an alert storm, or "are we talking to X" | `incident_response` |
| "Why is X failing / blocked / slow", or a firewall or integration diagnosis | `operations` |
| "Look for", "hunt", or a hypothesis to test | `threat_hunt` |

When the request makes the mode obvious, the agent records it with
`set_engagement(source="agent_inferred")`. Otherwise it asks the user one short
question before the first query and records the answer with `source="human"`.
`source="header"` records a mode supplied by a client or gateway header.

While the mode is `agent_inferred`, `get_engagement` and `set_engagement` return
`confirm_with_user: true`. The agent confirms the mode with the user in passing
and records it again with `source="human"`, which clears the flag. `source` is
provenance declared by the caller: it is audited and never used for
authorization. It defaults to `agent_inferred`.

## Modes

| Mode | Use for | Default window | Default result shape | Hidden tools |
| --- | --- | --- | --- | --- |
| `incident_response` | A known incident with indicators and a time window. | 24 h | `rows` | none |
| `threat_hunt` | A hypothesis tested over a wider window. | 7 d | `aggregate` | none |
| `operations` | Health, volume, and coverage questions. | 1 h | `aggregate` | `execute_xql_query` |
| `unset` | Every session until `set_engagement` is called. | 1 h | `aggregate` | `execute_xql_query` |

`unset` has no row of its own. It inherits the `operations` row, the most
conservative, including any `operations` override.

When `SCRIPT_RUN_ENABLED=true`, the endpoint script tools
(`list_endpoint_scripts`, `run_endpoint_script`, `get_endpoint_script_run`)
exist only in `incident_response` and `threat_hunt`. They are hidden and
refused in `operations` and `unset`. This lock is fixed in code and is not part
of `heavy_tools_hidden`, so a mode policy override cannot expose them there.

`get_dataset_query_guidance` returns the workflow for the current mode under
`engagement.workflow`, alongside the generic query workflow. While no engagement
is set, every tool result except the engagement tools ends with a one-line
text block telling the agent to infer or ask for the mode and call
`set_engagement`. The nudge is a separate content block, so payloads and output
schemas are unchanged.

In `incident_response`, the `set_engagement` reply also carries `first_steps`:
the investigation helpers the caller may run, starting with
`dataset_health(check_expected=true)`. It names only tools that are registered
and that policy allows in that mode, so it never widens access.

## Modes Only Narrow Access

`TOOL_ACCESS_POLICY` and `LOG_SEARCH_DATASET_POLICY` remain the only grants.

- `authorize_tool` evaluates group policy first. The mode is applied after that
  decision and can only turn an allow into a deny.
- Dataset policy does not read the mode at all.
- The mode policy schema has no grant fields. Unknown keys, unknown modes,
  negative units, windows above `DATASET_QUERY_MAX_TIMEFRAME_MS`, and attempts
  to hide the engagement tools are rejected at startup and fail closed at
  runtime.

Tests in `tests/test_engagement.py` check every mode against every tool in the
test universe, including a mode policy that hides nothing, and confirm that a
Tier1 principal still cannot reach raw XQL or an ungranted dataset.

## Tool Listing

`ToolPolicyMiddleware.on_list_tools` advertises only tools the caller can
invoke: tools denied by group policy and tools hidden by the current mode are
removed. An unverified identity or an invalid policy lists nothing.
`set_engagement` sends `notifications/tools/list_changed` so clients re-list
after a mode change. Hidden tools are also denied on call, so a client that
skips listing gains nothing.

## Tools

| Tool | Purpose |
| --- | --- |
| `set_engagement(mode, source, case_id, iocs, internal, front_ends, servers, window, notes)` | Record mode, source, and scope for this session. Omitted scope fields are restored from an existing case; an explicit empty list clears one. |
| `get_engagement()` | Current scope, `confirm_with_user`, the mode's policy, this session's recorded spend and the case's spend against the mode budget. |
| `record_fact(key, value, evidence_query_id, confidence)` | Record a finding. `evidence_query_id` must be a query this engagement ran. |
| `get_engagement_log(case_id)` | Facts and the query log for a case, or for this session when `case_id` is omitted. |

Add these four tools to `TOOL_ACCESS_POLICY` for every group that should use
them. The default policy grants them to `SOC` and `Tier1`; `Security` and
`Admin` hold `*`.

### Scope Validation

| Field | Accepts | Cap |
| --- | --- | --- |
| `iocs` | IPv4/IPv6 addresses, CIDR ranges, hostnames or domains (optional leading `*.`), MD5/SHA1/SHA256 hashes | `ENGAGEMENT_MAX_SCOPE_ITEMS` |
| `internal`, `front_ends`, `servers` | IP addresses, CIDR ranges, hostnames | `ENGAGEMENT_MAX_SCOPE_ITEMS` |
| `case_id` | 1-64 characters: letters, digits, `.`, `_`, `-`; must start with a letter or digit | - |
| `window` | Relative or absolute timeframe; relative windows are frozen to absolute epoch milliseconds | `DATASET_QUERY_MAX_TIMEFRAME_MS` |
| `notes` | Free text, control characters removed | 2000 characters |
| `record_fact.key` | Lowercase letters, digits, `_`, `.`, `:`, `-` | 64 characters |
| `record_fact.value` | String, number, or boolean | 1024 characters |

Values are normalized (lowercase hostnames, canonical IPs and networks) and
deduplicated. Strict scope formats keep instructions and markup out of data the
server later returns to agents. Notes and fact values are free text and are
returned with `content_trust: "untrusted_data"`.

## Storage

### Session State

The engagement is stored with an awaited `ctx.set_state`, so FastMCP scopes it
to `ctx.session_id`. The state key also carries a SHA-256 of the principal id,
tenant id, and auth source, and the record stores that owner hash. A second
principal presenting the same session id reads and writes a different key and
sees `unset`. Session state uses FastMCP's default one-day TTL. The session
query log keeps the last 200 queries and 200 facts.

### Case Store

Set `ENGAGEMENT_STORE_DIR` to persist cases across sessions. Each case is a JSON
file at `<dir>/<owner sha256>/<case_id>.json`, so a principal can only read its
own cases.

- The directory must be an absolute path outside the gateway repository and
  outside any git working tree. Startup fails otherwise.
- Directories are created `0700` and files `0600`. Writes are atomic.
- Symbolic-link case files, files over 2 MiB, and files whose recorded owner
  does not match the caller are refused.
- A case keeps the last 1000 queries and 500 facts.

The store is a single-process local file store. Use one replica, or a shared
volume with a single writer, until a shared backend is added.

## Query Telemetry

`run_xql_query` records every query in the session log, and in the case file
when a case is set. Each entry holds:

| Field | Source |
| --- | --- |
| `query_id`, `tool`, `mode`, `case_id` | Executor result and the current tool call |
| `dataset` | First `dataset = <name>` stage of the XQL, else `null` |
| `window` | The XSIAM timeframe sent with the query |
| `rows`, `number_of_results` | Rows returned and XSIAM's reported total |
| `query_cost_units` | Sum of XSIAM `query_cost`; tenant keys are discarded |
| `remaining_quota`, `remaining_quota_delta` | XSIAM `remaining_quota` and the drop since this session's previous query (kept for reference; not what `units` uses) |
| `units`, `units_source`, `units_estimated` | `query_cost_units` when present, else the cost guard's measured quota delta (`quota.actual_units`), else the estimate, flagged |
| `duration_ms`, `status`, `error_type` | Executor timing and outcome |
| `query_sha256` | Hash of the XQL; query text is never stored |

The quota delta is approximate: other consumers of the tenant quota fall into
it. The cost guard measures it from this process's last reading, or from a
later one that another gateway process left on the same case, so that
processes sharing a case do not each book the other's spend
([Measured cost](CONFIGURATION.md#measured-cost)). The case file keeps that
reading under `quota_readings`: the lowest `remaining_quota` of the UTC day for
each tenant, taken from replies measured by quota delta or recorded at their
estimate. Prefer `query_cost` when XSIAM returns it.

Recording is telemetry only. It never blocks, retries, or alters a query, and a
recording failure is logged and ignored.

## Cost Guard Hooks

The cost guard in `run_xql_query` makes spend decisions (see the cost guard
section of `CONFIGURATION.md`). It reads the current mode's
`approval_threshold_units` and `reserve_units`, the session spend, and the
engagement's `servers` list for its host-filter alternative. It also enforces
`session_budget_units`. Spent units are the larger of the session's and the
case's recorded spend, plus the high estimates of the principal's queries still
in flight. A query is refused (rule `budget`, not approvable) when the budget is
used up or even its low estimate would exceed it. A query whose low estimate
fits but whose high estimate would not needs approval, so a heavy or extreme
query can still run with approval inside the budget and the reserve. The
budget never replaces the reserve. With `ENGAGEMENT_STORE_DIR` set, spend is
also recorded in the case file, so the budget follows the case across
sessions. Case spend is read only from the caller's own case file, and
gateway processes sharing the store serialise case updates with a lock file
(`<case>.lock`) so no spend is lost.

Every query that reached XSIAM records spend: `query_cost` when XSIAM reports
it, else the measured drop in remaining quota, else (no earlier reading to
measure from, a timeout or a failure with no reply) the estimate's high, flagged
`units_estimated`. If the session record or the case file cannot be read
(corrupt, oversized, a symbolic link, owned by another principal, or the state
store is down), queries are refused with rule `budget_unknown` until the
record is repaired; the budget is never silently switched off. A `budget`
refusal says which ledger the budget was counted on ("recorded on this case
across sessions", with the case id, or "recorded on this session") and gives
the recorded units and the units held by this process's queries still running
separately. The case ledger is the caller's own: case files are per principal.
It
carries `budget_units`, `recorded_units`, `inflight_units`, `spent_units` (their
sum), `session_spent_units`, `case_spent_units` and `budget_basis`
(`budget_unknown` carries `budget_units` and `budget_basis`), and both are
audited like the other cost guard rules.

A new `case_id` starts with no case spend. The session's own spend still
counts across case switches within the session, so switching case ids does not
reset the budget there. A new MCP session with a new case id does start from
zero; the tenant-wide reserve, the approval threshold and the per-principal
daily approval cap remain the backstops for that.

The engagement module supplies the guard's inputs and makes none of the decisions:

| Hook | Returns |
| --- | --- |
| `usecase.engagement.get_mode_policy(mode=None)` | The `ModePolicy` for a mode, defaulting to the current tool call's mode. |
| `usecase.engagement.current_mode()` | Mode of the current tool call. |
| `usecase.engagement.get_session_spend(ctx, principal)` | Query count and recorded units for this session. |
| `usecase.engagement.get_case_spend(ctx, principal)` | Units and query count recorded on the current case across sessions, or `None` without a case file. |
| `MCPContext.mode`, `MCPContext.case_id` | Set on every principal returned by `resolve_mcp_context`. |

`ModePolicy` fields: `default_window_ms`, `approval_threshold_units`,
`session_budget_units`, `reserve_units`, `default_result_shape`,
`heavy_tools_hidden`.

Budgets are spend ceilings for the cost guard, not access grants. Mode changes
are audited, and the session query log survives mode changes, so switching mode
does not reset recorded spend. A new MCP session starts with no recorded spend;
the tenant-wide reserve is the backstop.

## Sizing The Reserve And Budgets For Incident Days

`get_engagement` returns `tenant_quota`: this gateway process's estimate of the
remaining units today (with `remaining_source` and `remaining_age_seconds`), the
mode's `reserve_units`, units held by this process's queries in flight, and
`usable_units`. They are estimates, not the tenant's exact balance: other gateway
processes and API clients sharing the quota appear only at the next XSIAM
reading. Every query
result's `quota` block carries the same figures, and adds `low_quota_warning`
once usable units fall below `COST_GUARD_LOW_QUOTA_WARNING_UNITS` (by default the
highest unit band's upper bound). Watch it during a long investigation; the
first sign of trouble should be the warning, not a `reserve` refusal.

To size the policy for a day with an active incident:

1. Find the tenant's daily XQL budget (the licence's daily allowance) and set
   `COST_GUARD_DAILY_QUOTA_UNITS` to it if `get_quota` on the tenant does not
   report `remaining_quota`.
2. Set `reserve_units` to what automation (correlation rules, playbooks, the
   learner) spends on a busy day, plus a margin. The reserve is tenant-wide and
   approval never overrides it.
3. Give `incident_response` a `session_budget_units` that, summed over the
   analysts expected to work the incident at once, fits in the daily budget less
   the reserve. A day of heavy hunting can spend most of a small tenant's quota in
   a couple of hours.
4. Keep `threat_hunt` and `operations` budgets small on incident days, so a hunt
   does not starve the incident.

## Mode Policy Overrides

`ENGAGEMENT_MODE_POLICY` is a JSON object of per-mode overrides merged over the
defaults above:

```bash
ENGAGEMENT_MODE_POLICY='{"threat_hunt":{"session_budget_units":10,"heavy_tools_hidden":["execute_xql_query"]}}'
```

An `unset` entry is applied on top of the inherited `operations` row. Default
units are a conservative starting point. Tune them to the tenant's daily XQL
quota.

`heavy_tools_hidden` can also hide the endpoint script tools in
`incident_response` or `threat_hunt`. It cannot show them in `operations` or
`unset`.

## Audit

Every audit event carries `engagement.mode`, `engagement.case_id`, and
`engagement.source`. The start event records the engagement before the call; the
end event records it after the call, so a `set_engagement` end event shows the
new mode and source and `result.previous_mode`. `set_engagement` requests log
the mode, source, case id, and scope list sizes, never scope values or notes. `record_fact` requests log the key, evidence query id,
and confidence, never the value.

## Continuation Cursors

Cursor version 2 binds the mode and case id. A cursor issued in one mode or
case is rejected in another, so changing the engagement invalidates open
cursors.
