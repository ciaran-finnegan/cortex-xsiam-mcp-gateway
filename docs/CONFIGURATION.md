# Configuration

Configuration is loaded from environment variables and an optional `.env`
file in the working directory, environment variables win. Keep API keys and
other secrets out of `.env` and inject them at start, see
[Secrets And API Keys](SECRETS.md). Do not commit `.env` files.

## Required XSIAM API Settings

| Variable | Description |
| --- | --- |
| `CORTEX_MCP_PAPI_URL` | XSIAM tenant API URL. If missing `api-`, the client normalizes the hostname. |
| `CORTEX_MCP_PAPI_AUTH_HEADER` | XSIAM API key value. |
| `CORTEX_MCP_PAPI_AUTH_ID` | XSIAM API key ID. |

Do not write the key into `.env`, the MCP client's config file or a command
line. [Secrets And API Keys](SECRETS.md) shows how to inject it at start from
1Password, the macOS Keychain or the Windows SecretStore.

## MCP Server Settings

| Variable | Default | Description |
| --- | --- | --- |
| `MCP_TRANSPORT` | `stdio` | `stdio` or `streamable-http`. |
| `MCP_HOST` | `0.0.0.0` | Host for HTTP transport. |
| `MCP_PORT` | `8080` | Port for HTTP transport. |
| `MCP_PATH` | `/api/v1/stream/mcp` | HTTP MCP path. |
| `MCP_ALLOW_UNAUTHENTICATED_HTTP` | `false` | Explicit isolated-test override. HTTP startup otherwise fails when identity mode is `none`. |
| `LOG_LEVEL` | `INFO` | Python log level. |

## Dataset Policy

`LOG_SEARCH_DATASET_POLICY` is a JSON object mapping group names to allowed
datasets. Use `*` to allow all datasets.

```bash
export LOG_SEARCH_DATASET_POLICY='{
  "Security": ["*"],
  "Tier1": ["xdr_data"],
  "CloudTeam": ["xdr_data", "cloud_audit_logs"]
}'
```

For local development before incoming identity is wired in:

```bash
export LOG_SEARCH_DEFAULT_PRINCIPAL_ID="dev-analyst@example.com"
export LOG_SEARCH_DEFAULT_GROUPS="Security"
```

Do not use default groups as a production authorization mechanism.

### Tenant dataset list cache

`list_log_datasets`, `find_datasets`, `validate_xql` and the investigation
helpers share one per-process cache of the tenant dataset list (the XSIAM
`get_datasets` reply), so repeated calls within the cache lifetime ask XSIAM
once. Concurrent first calls may each ask; `get_datasets` spends no quota.

| Variable | Default | Description |
| --- | --- | --- |
| `DATASET_LIST_CACHE_TTL_SECONDS` | `300` | How long a fetched dataset list is reused, at most `3600`. `0` disables the cache. A dataset created in the tenant can take this long to appear, and a deleted one this long to disappear from listings (dataset policy still applies, and a query on it fails at XSIAM). |

- Entries are keyed by the XSIAM tenant, the credential profile and a one-way
  fingerprint of the key the request uses, the same fingerprint the cost guard's result
  cache uses. Principals on different profiles never share a list, and a
  rotated key misses. The key is never stored, and the fingerprint is never
  logged or returned.
- The cache holds the unfiltered tenant list. Dataset policy is applied to it
  per principal on every call, exactly as to a fresh reply.
- The credential broker is asked before every lookup, so a principal it now
  rejects is not served a cached list.
- A failed, forbidden or malformed `get_datasets` reply is not cached; the
  tool falls back as before and the next call asks again. A reply whose items
  all lack a recognisable dataset name counts as a failed listing too, so tools
  fall back to the policy dataset names instead of reporting no datasets.
- An empty list is returned as the tenant's list but never cached, so a
  transient empty reply cannot hide every dataset for the cache lifetime.
- At most 16 lists are kept per process.
- Tools still report `source: xsiam_api` for a cached list, since it came from
  that API.

## Dataset Catalogue

`find_datasets` searches an authored catalogue that describes what each dataset
holds and which fields identify a host, user, IP address, or cloud resource.
The gateway ships a built-in catalogue of vendor-standard Cortex and marketplace
datasets. Describe site-specific datasets in an overlay file that lives outside
this repository.

| Variable | Default | Purpose |
| --- | --- | --- |
| `DATASET_CATALOGUE_OVERLAY_PATH` | empty | Path to an operator-authored overlay JSON file. Overlay entries win over built-in entries. An unreadable, oversized, or invalid overlay stops the server at startup. |
| `DATASET_HEALTH_EXPECTED_SOURCES` | `{}` | JSON object from engagement mode to expected log sources (dataset names or `domain:<catalogue domain>`), checked by `dataset_health(check_expected=true)`. Not writable through any tool. A malformed value is refused at call time. A mode with no list returns `status: "not_configured"`, not an empty healthy report. See [Investigation Helpers](INVESTIGATION_HELPERS.md). |

See [Dataset Catalogue](DATASET_CATALOGUE.md) for the file format and security
properties.

## Raw XQL Privilege

`execute_xql_query` is restricted to groups listed in
`RAW_XQL_PRIVILEGED_GROUPS`. It additionally requires that dataset policy grant
the principal `*`, because raw XQL can contain joins and subqueries that cannot
be authorized from one caller-declared dataset.

```bash
export RAW_XQL_PRIVILEGED_GROUPS="Security,Admin"
```

Use this raw XQL tool only for high-trust roles. Every raw query must end with a
numeric `| limit N` stage; the server strips `//` and `/* */` comments, then
clamps that stage to `DATASET_QUERY_MAX_ROWS` before execution, so a limit
written inside a comment does not count. Prefer `query_dataset` for routine
agent workflows because it requires an explicit dataset and compiles only
allowlisted query operations.

## Output Redaction

`OUTPUT_REDACTION_POLICY` names fields, per dataset, whose values some groups
must not see. It is a JSON list of rules. Empty or unset (the default) redacts
nothing and changes no output.

```bash
export OUTPUT_REDACTION_POLICY='[
  {"datasets": ["acme_hr_*"], "fields": ["salary", "home_*"], "exempt_groups": ["HR"]},
  {"datasets": ["acme_hr_payroll"], "fields": ["bank_account"], "exempt_groups": ["Payroll"]}
]'
```

| Key | Required | Meaning |
| --- | --- | --- |
| `datasets` | yes | Dataset names or `*` / `?` globs. |
| `fields` | yes | Field names or globs. A name also covers its dotted sub-fields, and a dotted name such as `contact.email` also covers the `contact` column that holds it. A glob may appear only after the last dot (`user.*`, not `*.email`), because the parent part names the column that is redacted whole. |
| `exempt_groups` | no | Groups that see the fields of this rule. Exact group names, as in dataset policy. |

A field in a matching dataset is redacted for a principal unless one of the
principal's groups is in that rule's `exempt_groups`. Exemption is per rule: in
the example a principal in `HR` and `Analyst` sees `salary` but not
`bank_account`. Dataset and field names match without regard to case. When any
rule applies to a principal on a dataset, the raw-record fields `_raw_log`,
`raw_log`, `_raw_json`, `raw_json` and `_raw` are redacted there as well,
whether or not the rule names them, because they carry every field's value.

The policy is validated at startup. A malformed value stops the server: bad
JSON, not a list, an unknown key, an empty `datasets` or `fields` list, a
name with characters other than letters, digits, `_`, `.`, `-`, `*` and `?`, or
a field pattern with a glob before its last dot. If
the value becomes unreadable at run time, every call that returns or tests row
values is refused. No tool reads or changes the policy.

What a principal subject to a rule gets:

| Path | Behaviour |
| --- | --- |
| `query_dataset`, `continue_dataset_query`, `search_logs` | A redacted field in a filter, sort, group-by, metric, metric alias or time bucket is refused before the query runs, with error `output_redaction`, the rule (`filter`, `sort`, `group_by`, `metric`, `metric_alias` or `time_bucket`), the dataset and the field. Dry runs are refused the same way. A projected redacted field is returned as `"[REDACTED]"`, nulls included, and the response carries a `redaction` block naming the redacted fields and the number of values. |
| `discover_log_fields`, `dataset_health` field lists | Field names stay visible. A redacted field is marked `"redacted": true` and its type is reported as `redacted`. |
| Helpers built on typed plans: `entity_activity`, `dataset_health`, `resolve_entity`, `firewall_traffic`, `firewall_verdict`, `threat_intel_lookup` | The same rules. A helper whose own plan filters, sorts, groups or measures on a redacted field is refused; projected values in samples and summaries are replaced. `provenance.redaction` lists the redacted fields per dataset. |
| `coverage_gap` | Refused (rule `generated_query`) when any rule applies to the caller on either dataset, because its joined output is derived from host fields. |
| `execute_xql_query`, `validate_xql` with `probe` | Refused (rule `raw_xql`) when any rule applies to the caller on a dataset the query reads. Refused (rule `raw_xql_unresolved_dataset`) when the caller is subject to any rule and the query's datasets cannot all be named: a top-level pipeline or a subquery (in a `join`, a `union` or an `in (...)` filter) that starts from no dataset clause, so reads the tenant's default query target, even when another part of the query names a dataset; `preset`, `datamodel`, `call`, `cold_dataset`; or a dataset that is not a plain name. `validate_xql` static checks still run; only the probe, which reports whether a row matched, is refused. |
| `get_cases`, `get_case_details` | Refused (rule `api_records`) when a rule applies to the caller on `cases`, `incidents`, `alerts` or `issues`. These API records cannot be redacted field by field, and case descriptions are generated from alerts and usually name the host and user. |
| `get_issues`, `get_alert_playbook_run` | Refused (rule `api_records`) when a rule applies to the caller on `alerts` or `issues`. |
| Response actions `update_case`; `update_alert`; `block_hash` and `allow_hash` with a `case_id` | Refused (rule `api_records`) under the same rules as `get_cases` (for `update_case` and the hash tools with a `case_id`) and `get_issues` (for `update_alert`), before anything is read from XSIAM. Each reads the case or alert it changes and shows it in its first, unapproved call. The feature's own switch and groups are checked first, so a caller who may not use the tool learns nothing about the policy. `block_hash` and `allow_hash` without a `case_id` read no case. |
| `isolate_endpoint`, `unisolate_endpoint`, `quarantine_file`, `restore_file`, `scan_endpoint` | Not covered: their previews show endpoint names and users from the endpoint API, like `get_filtered_endpoints`. Control them with `TOOL_ACCESS_POLICY` and each feature's groups. |
| Any tool the gateway has not classified, such as an operator's custom or remote component tool | Refused (rule `unclassified_tool`) for a principal subject to any rule, because nobody has said whether it returns redacted values. Every built-in and bundled OpenAPI tool is classified in `TOOL_REDACTION_CLASSES` in `src/usecase/output_redaction.py`, and a test fails when one is not. |

A continuation cursor is bound to the redaction policy as well as the dataset
policy, so changing the redaction policy invalidates outstanding cursors, and
the continued plan is checked again on every call. The audit event of each call
carries an `output_redaction` object with the datasets redacted, the number of
fields and values redacted, and the rule and dataset of every refusal. It never
holds field names or values. See
[Security Model](SECURITY_MODEL.md#output-redaction) for what redaction does and
does not protect against.

## Incoming Identity

HTTP transport supports four identity modes: Entra bearer tokens, a trusted
gateway's signed headers, either of those, or static client API keys.

| Variable | Default | Description |
| --- | --- | --- |
| `MCP_IDENTITY_AUTH_MODE` | `none` | `none`, `entra`, `gateway`, `entra_or_gateway`, or `api_key`. Use `none` only for local development or isolated stdio use. |
| `ENTRA_TENANT_ID` | empty | Tenant ID used to derive Entra issuer and JWKS URL. |
| `ENTRA_AUDIENCE` | empty | Expected `aud` claim for this MCP API. Required for Entra mode. |
| `ENTRA_ISSUER` | derived | Optional explicit expected issuer. |
| `ENTRA_JWKS_URI` | derived | Optional explicit JWKS URL. |
| `ENTRA_REQUIRED_SCOPES` | empty | Comma- or space-separated scopes required on bearer tokens. |
| `ENTRA_GROUPS_CLAIM` | `groups` | Claim containing group IDs or names. |
| `ENTRA_ROLES_CLAIM` | `roles` | Claim containing app roles. |

Gateway mode validates a signed forwarding contract rather than trusting plain
headers:

| Variable | Default | Description |
| --- | --- | --- |
| `MCP_GATEWAY_SHARED_SECRET` | empty | HMAC secret shared only between the trusted gateway and this MCP service. |
| `MCP_GATEWAY_ALLOWED_ISSUERS` | empty | Optional comma-separated gateway issuer allowlist such as `portkey,litellm`. |
| `MCP_GATEWAY_MAX_CLOCK_SKEW_SECONDS` | `300` | Maximum age/skew for signed gateway assertions. |
| `MCP_GATEWAY_NONCE_CACHE_SIZE` | `10000` | Maximum in-memory replay entries for signed assertions. Saturation fails closed until entries expire. Use shared replay state before running multiple replicas. |

The gateway signature covers issuer, principal, groups, roles, timestamp, and
nonce. Do not deploy gateway mode unless the MCP service is reachable only from
the trusted gateway or a network segment with equivalent controls.

### Static client API keys

`api_key` mode is for a small test group before an identity provider is wired
in. Each person gets their own key, so the audit trail still names who made
each call. It accepts nothing else: Entra tokens and gateway headers are
rejected while it is on.

| Variable | Default | Description |
| --- | --- | --- |
| `MCP_API_KEYS` | empty | JSON object of key id to entry. Holds SHA-256 hashes only. Empty rejects every caller. |

A client sends `Authorization: Bearer xgw_<key_id>.<secret>`. The key id is
3-64 characters of `a-z`, `0-9` and hyphen. The secret is at least 32
URL-safe characters; generate it with a CSPRNG, for example
`python -c "import secrets; print(secrets.token_urlsafe(32))"`. The registry
entry stores the SHA-256 of the whole token:

```json
{
  "analyst-one": {
    "sha256": "<64 lowercase hex chars>",
    "principal": "analyst.one",
    "groups": ["Tier1"],
    "expires": "2027-01-31"
  }
}
```

| Field | Required | Meaning |
| --- | --- | --- |
| `sha256` | yes | SHA-256 of the full token, lowercase hex. Two entries cannot share one. |
| `principal` | yes | The identity written to audit events and used for per-principal caps. |
| `groups` | no | Groups for `TOOL_ACCESS_POLICY`, the dataset policy and raw XQL privilege. None means no tool access. |
| `expires` | no | `YYYY-MM-DD`. The key stops working at 00:00 UTC on that date. |
| `disabled` | no | `true` revokes the key without removing the entry. |
| `created`, `note` | no | Free text for the operator. Ignored. |

The server refuses to start on a malformed registry, and an unknown field is
malformed, so a misspelt `groups` cannot silently drop a restriction. A key id
or field name that appears twice is malformed too, so an old entry left beside
a disabled one cannot stay active. A wrong
key id and a wrong secret get the same `401`. Rejections are logged with the
key id only.

Keep these keys out of files and chat. Inject `MCP_API_KEYS` at start from the
secret store, the same way as the XSIAM API key, and have each person keep
their token in the OS credential store ([Secrets](SECRETS.md)). The keys do
not expire unless you set `expires`, there is no rate limit on guesses beyond
the 256-bit secret, and revocation takes a restart. Move to `entra` mode
before widening access.

## Tool Policy

`TOOL_ACCESS_POLICY` maps verified groups/app roles to allowed MCP tools.

```bash
export TOOL_ACCESS_POLICY='{
  "Security": ["*"],
  "Tier1": [
    "get_log_search_guidance",
    "get_dataset_query_guidance",
    "get_xql_help",
    "find_datasets",
    "resolve_entity",
    "firewall_traffic",
    "firewall_verdict",
    "entity_activity",
    "dataset_health",
    "threat_intel_lookup",
    "coverage_gap",
    "list_log_datasets",
    "discover_log_fields",
    "query_dataset",
    "continue_dataset_query",
    "search_logs",
    "get_xql_query_quota",
    "get_cases",
    "get_issues",
    "set_engagement",
    "get_engagement",
    "record_fact",
    "get_engagement_log"
  ]
}'
```

Tool policy is enforced for every MCP tool invocation. Dataset policy still
runs inside discovery and query tools. Tools a principal cannot invoke are not
advertised in `tools/list`.

`run_endpoint_script` and `get_endpoint_script_run` also need a group in
`SCRIPT_RUN_GROUPS`; a `*` grant does not cover them. See
[Endpoint script execution](#endpoint-script-execution).

## Engagement Modes

| Variable | Default | Description |
| --- | --- | --- |
| `ENGAGEMENT_STORE_DIR` | empty | Optional absolute directory for principal-scoped case files. Must be outside the repository and any git working tree; startup fails otherwise. Empty keeps engagements in session state only. |
| `ENGAGEMENT_MODE_POLICY` | empty | JSON per-mode overrides of default window, approval threshold, session budget, reserve units, default result shape, and hidden tools. Empty uses the built-in defaults. `unset` inherits the `operations` row. |
| `ENGAGEMENT_MAX_SCOPE_ITEMS` | `100` | Maximum entries per scope list in `set_engagement`; valid range 1-1000. |

Modes only narrow what `TOOL_ACCESS_POLICY` grants. See
[Engagement Modes](ENGAGEMENT_MODES.md).

`validate_xql` is granted like any other tool; the default policy gives it to
`Admin` and `Security` only. Its optional probe also requires the raw-XQL grants.

## Structured Dataset Query Limits

| Variable | Default | Description |
| --- | --- | --- |
| `DATASET_QUERY_MAX_ROWS` | `100` | Maximum rows or aggregate groups returned by one call; valid range 1-1000. `query_dataset`, `continue_dataset_query` and `search_logs` reserve one XSIAM result slot for a lookahead row that tells a cut result from a complete one, so their effective maximum is 999. |
| `DATASET_QUERY_MAX_FIELDS` | `25` | Maximum projected fields. Unrequested fields are removed server-side. |
| `DATASET_QUERY_MAX_FILTERS` | `20` | Maximum typed filters. |
| `DATASET_QUERY_MAX_METRICS` | `8` | Maximum aggregate metrics. |
| `DATASET_QUERY_MAX_GROUP_FIELDS` | `5` | Maximum aggregate grouping fields. |
| `DATASET_QUERY_MAX_RESPONSE_BYTES` | `65536` | Approximate serialized row budget. |
| `DATASET_QUERY_MAX_CELL_CHARS` | `2048` | Maximum string length per result cell. |
| `DATASET_QUERY_MAX_TIMEFRAME_MS` | `2592000000` | Maximum relative/absolute timeframe span; default 30 days. |
| `DATASET_QUERY_CURSOR_SECRET` | empty | Secret used to encrypt and authenticate continuation cursors. Required for continuation. |
| `DATASET_QUERY_CURSOR_TTL_SECONDS` | `900` | Cursor validity period. |
| `XQL_MAX_CONCURRENT_QUERIES` | `4` | Process-level XQL concurrency, hard-capped at XSIAM's four-query limit. |
| `XQL_START_RETRY_ATTEMPTS` | `1` | Retries of `start_xql_query` when the request certainly never reached XSIAM (connection refused, could not be opened, or connect or pool timeout); valid range 0-2. An HTTP 5xx, a read or write error, a dropped connection or a read timeout is never retried, because XSIAM may already have started and billed the query. |
| `XQL_START_RETRY_BACKOFF_SECONDS` | `2` | Wait before each start retry, multiplied by the retry number; valid range 0-30. |
| `XQL_MAX_QUERY_CHARS` | `32768` | Maximum compiled or privileged raw XQL length. |
| `XQL_ENUM_FIELDS` | `{}` | JSON object mapping dataset names or glob patterns to enum-backed field names, for `validate_xql`. Adds to the built-in vendor-standard list. Example: `{"sample_*": ["event_category"]}`. |

Cursor state is bound to principal, tenant, auth source, groups, query plan,
engagement mode, case id, and the current dataset-policy hash. A policy,
identity, or engagement change invalidates the cursor, and policy is checked
again on continuation.

## XQL Cost Guard

Every XQL query, whether raw, typed, discovery, or helper, passes the cost guard
in `run_xql_query` before submission. XSIAM charges compute units for bytes
scanned, and the API budget is shared with SOC tooling and playbook automation;
once it is spent, every query fails until 00:00 UTC.

Every query tool requires a `timeframe` (`{"from_ms": ..., "to_ms": ...}` or
`{"relative_ms": ...}`; the API shapes `{"from", "to"}` and `{"relativeTime"}`
are accepted). There is no server default window. The span is checked against
`DATASET_QUERY_MAX_TIMEFRAME_MS`, and so is any `config timeframe = <n><unit>`
stage inside raw XQL. `config timeframe between ...` is rejected; pass absolute
ranges in the `timeframe` argument.

The guard classifies each query as `light`, `medium`, `heavy`, or `extreme`
from a score:

| Factor | Points |
| --- | --- |
| Dataset tier `light` / `medium` / `heavy` (highest tier referenced; no dataset clause counts as `heavy`) | 0 / 1 / 4 |
| Window up to 1 d / 7 d / 30 d / 90 d / longer | 0 / 1 / 2 / 3 / 4 |
| Heavy dataset with a positive `=` or `in` filter on a field in `COST_GUARD_SELECTIVE_FIELDS` | up to 3 window points removed |
| Heavy dataset with a positive `=`, or an `in` list of at most two values, on a field in `COST_GUARD_PARTITION_FIELDS` | up to 2 window points removed |
| Heavy dataset with neither filter, over more than a day | +1 |
| `contains`, `~=`, `regextract`, `regexcapture` on that same un-narrowed scan | +1 |
| A raw-record field (`_raw_log`, `raw_log`, `_raw_json`, `raw_json`, and `_raw_` / `raw_` followed by `xml`, `data`, `event`, `message`, `msg`, `text` or `payload`) or `to_json_string(` | +2, and on a medium or heavy dataset +1 more for each window point after the first |
| `join`, `union`, `dedup` / `search` / `call` | +1 each / +2 / +3 |

Scores up to 2 are light, up to 4 medium, up to 6 heavy, and above that
extreme. A query with only dataset, `fields`, `limit`, and `config` stages is an
early-exit sample: it scores its tier and window points minus two and takes no
selectivity, text-scan, or stage penalties, so a bounded sample of a heavy
dataset over a day or less is light and the same sample over 90 days is heavy.
Field discovery and `validate_xql` field checks are such samples.

A raw-record field holds each event's whole text, so reading one, in a filter,
a regex or the output, scans every byte in the window and no index helps. It is
recognised by name on any dataset; the name must stand alone, so
`raw_log_count` is some other field. On a light dataset the penalty is flat. On
a medium or heavy one it grows with the window, counted after any host or
partition narrowing: +2 up to 7 days, +3 up to 30 days, +4 up to 90 days and +5
beyond. A 30-day regex on `raw_log` in `cloud_audit_logs` (medium) therefore
scores 6, heavy at 2 to 9 units, and needs approval in every mode; it measured
7.1 units when the earlier flat rule, which also knew only `_raw_log`, had
rated it medium at up to 2.5.
Comments and string literals are removed before parsing, so neither can hide or
fake a stage. A host or partition filter counts only in a filter stage without
`or`, never under `not`, and only when it compares the field with literals: a
field compared with itself, with another field or with a function result earns
nothing, and a host list may name at most 20 values. Every pipeline that reads a
heavy dataset needs its own filter, so a filter on one side of a join does not
narrow the other, and a heavy dataset added by `union <name>` is never narrowed.
The filter must also come before any stage that aggregates, joins, sorts, limits
or otherwise reshapes the rows, and before an `alter` or `fields` stage that
assigns the field, so it is the dataset's own field being filtered. A `not`
that encloses the comparison at any depth cancels the credit. The narrowing
credits take points off the window only, so a narrowed query never scores below
its tier.

The dataset tier is the first of: an exact dataset name in
`COST_GUARD_DATASET_TIERS`; the authored catalogue `volume` when the catalogue
is installed (`very_high` is heavy, `high` medium, `medium` and `low` light); a
glob in `COST_GUARD_DATASET_TIERS`; `COST_GUARD_DEFAULT_TIER`. Pin a dataset by
exact name when its recorded `actual_units` disagree with its catalogue volume.
`auth_logs` is built from endpoint telemetry and carries its volumes, so it is
heavy like `xdr_data`, the `xdr_*` datasets and the `*_story` datasets: the
default tier map pins it and the catalogue lists it as `very_high`, which keeps
it heavy under an operator's own tier map that does not name it. It used to
take medium from a catalogue volume of `high`, which rated a 7-day aggregate
with a `contains` filter and no host filter light (up to 0.5 units); the same
query is now extreme, and without the `contains` it is heavy.

The points and the default bands were fitted to 880 queries with recorded
compute units, taken from eight days of one tenant's `xql_query_center_history`.
What that sample showed:

- The dataset and the window alone do not predict cost. On endpoint telemetry
  an equality on a host key cost 0.1 units at the median and 1.1 at the 90th
  percentile for any window up to 30 days, and an `event_type` equality over 30
  days cost 0.2 to 1.4. The same 30 days with neither filter cost up to 15.
- Pattern matching made no measurable difference on light and medium datasets
  or on narrowed scans.
- Firewall traffic, URL and cloud flow logs on their own never cost more than
  0.4 units, including 90-day pattern scans, so the defaults pin them to medium.
  Joined to endpoint telemetry, a 7-day query cost 5 to 8.
- The same query cost 0.06 units on a quiet day and up to 3.6 in a burst of
  thirty concurrent runs. A band is a typical range, and the reserve and the
  session budget are what bound a bad day.

Against that sample the old points asked for approval on 635 of 880 queries in
`threat_hunt` mode, 621 of which cost less than the threshold. These points ask
on 66, and every query that cost more than 3.7 units is among them. Refit the
tier map and bands against the `actual_units` each result records.

When learning is enabled and the learned cost table has an active entry for a
single-dataset query, the guard uses its units instead of the seed band. Cost
entries measured by the gateway are keyed on dataset, window bucket,
selectivity and the query's seed cost class (its shape), and the guard looks
for that same-shape entry first. Only a same-shape entry measured by the
gateway from at least 3 observations (or `LEARNING_COST_MIN_OBSERVATIONS`, if
higher) may lower the estimate below the seed band, and never below its own
measured high (or 0.001 units). Otherwise the guard falls back to the entry
keyed on dataset, bucket and selectivity alone (written by the history backfill
and by gateways before the shape was recorded): it can raise the estimate
freely but lower `high_units` only to the seed band's low bound, so cheap
`filter | limit` queries cannot pull an aggregate's estimate down. A heavy or
extreme query whose seed estimate is above the approval threshold still needs
approval after a learned cost lowers it; learning corrects the units the
reserve and budget see, not the approval rule. The reserve check still uses
the estimate's high bound. With no tenant pack
(`TENANT_PACK_DIR`) or with learning off, every estimate is a seed value: the
gateway warns at start-up and `set_engagement` says so once per session
(`cost_estimates_notice`). `actual_units_approximate` is true in a result's
`quota` block when `actual_units` comes from the drop in remaining quota, which
other gateway processes on the same tenant also move
(see [Measured cost](#measured-cost)). An entry built only from the
[history backfill](LEARNING.md#history-backfill) can raise the estimate but not
lower it. The class, and so the long-running-slot rule, stays the seed class. The estimate's `factors` then carry
`units_source: "learned"`, the entry id, `learned_scope` (`query_shape` or
`dataset`) and the seed band (`seed_low_units`, `seed_high_units`).

Rules, in order:

1. A cached result for the same principal, groups, dataset policy, XSIAM
   credential profile, profile configuration, API key fingerprint, query text,
   timeframe, and limit is returned within `COST_GUARD_CACHE_TTL_SECONDS`
   without spending quota. The credential broker is checked first, so a principal it now rejects
   gets no cached result.
2. While `COST_GUARD_LONG_SLOT_LIMIT` queries have held a query slot longer than
   `COST_GUARD_LONG_SLOT_SECONDS`, new heavy and extreme queries are refused.
3. Any query whose estimate (the band's high bound), plus the estimates of
   queries in flight, would take the remaining quota below the reserve is
   refused. Approval never overrides the reserve. The remaining quota comes
   from the last XSIAM reply; when that is missing or older than
   `COST_GUARD_QUOTA_STALE_SECONDS`, the guard reads `/xql/get_quota` and uses
   its `remaining_quota`, or `COST_GUARD_DAILY_QUOTA_UNITS` minus
   `daily_used_quota`. If it still cannot tell, heavy and extreme queries are
   refused. On a tenant whose `get_quota` reply has no `remaining_quota`, only a
   light query (whose result reports it) or `COST_GUARD_DAILY_QUOTA_UNITS`
   makes the figure known, and the refusal says so; the gateway logs a warning
   at start-up while that setting is `0`. `get_xql_query_quota` records the
   remaining units whenever it can work them out, so it clears the refusal when
   the daily budget is set. A query that times out or fails without a reply after its start
   request was sent stays debited at its estimate until the next XSIAM
   reading, because XSIAM may still be running it. A query cancelled before
   submission is released without a debit.
4. A query whose estimate exceeds the approval threshold needs approval. When
   the MCP client supports elicitation, the guard asks the analyst directly with
   the estimate and alternatives, and only an accepted prompt approves: a
   cancelled, timed-out or failed prompt is refused (`approval_cancelled`) and
   never falls back to the `approval` argument. Without elicitation, the tool's
   `approval` argument must carry the analyst's own words; the gateway stores
   only its SHA-256 and counts the approved units against a per-principal daily
   cap. An explicit decline is final for that call.

The approval threshold and reserve come from the current engagement mode's
policy (`get_mode_policy`, set with `ENGAGEMENT_MODE_POLICY`); the settings
below are used only if that policy cannot be read. `session_spent_units` is the
spend in the engagement session log plus the current query. Only queries that
reach XSIAM are written to the engagement log: a refusal runs nothing, and a
cache hit is a repeat of a query already logged under the same mode and case. An `approval` string is an accountability record, not proof
that a human typed it; the cap bounds what an agent could approve for itself,
and clients with elicitation never rely on it.

A refusal returns `success: false`, `error: "cost_guard"`, a `message` beginning
"Query not allowed by the cost guard", the `rule` (`approval_required`,
`approval_declined`, `approval_cancelled`, `approval_cap`, `reserve`,
`long_running_slots`, `budget` or `budget_unknown`), the
`estimate`, `remaining_units`, `reserve_units`, `approval_threshold_units`,
`mode`, and deterministic `alternatives`, each with its own estimate: the last
7 days and 24 hours of the window, a host filter when the engagement lists
servers, counts instead of rows, a cheaper dataset that the principal may query
(field names differ, so it carries no XQL), and the unchanged XQL for the XSIAM
console, which is not charged to the API quota. A query run in the console is
outside this gateway: its cost guard, MCP audit events, raw-XQL privilege
check, and dataset policy do not apply. This repository does not define the
console's own authorization, audit, or cost controls; confirm them separately
before relying on that alternative.

The mode's `session_budget_units` is enforced with rule `budget`
([Engagement Modes](ENGAGEMENT_MODES.md#cost-guard-hooks)). Despite the name,
the budget is not always per MCP session: it is checked against the larger of
the session's recorded spend and, with `ENGAGEMENT_STORE_DIR` set, the spend
recorded on the case by every session and gateway process the same principal
worked it from. Case files are per principal, so two analysts who use one case
id each have their own case spend and their own budget; nothing here is a
limit across analysts. The refusal says which ledger applied and gives the
recorded units and the units held by queries still running separately:

```text
Query not allowed by the cost guard (budget): the incident_response mode's
session budget is 25 units; it is counted per case, not per MCP session: 22.8
units are recorded on this case across sessions (case HUNT-1) and 0.5 more are
held by queries still running; even the low estimate of 2 units would exceed
it. ...
```

The held units are the estimates of this principal's queries still running in
this gateway process. Queries running in another gateway process are not seen
until their spend is recorded on the case.

With a case the message says the budget is counted per case even while this
session is the case's only one, because a new session on the case starts from
the case's spend. Without a case, or when this session alone has spent more
than the case shows (after a switch to a new case id), the same message reads "22.8 units are recorded on this session". The payload
carries `budget_units`, `recorded_units`, `inflight_units` (the held estimates),
`spent_units` (their sum), `session_spent_units`, `case_spent_units` and
`budget_basis` (`case` or `session`). A new MCP session on the same case
therefore starts with the case's spend, not with zero; a new `case_id` starts
from the session's own spend.

### Measured cost

`actual_units` is XSIAM's `query_cost` when the reply carries one. Most tenants
report only `remaining_quota`, a tenant-wide figure, so the guard then takes
the drop since this gateway process's last reading of it
(`actual_units_source: "remaining_quota_delta"`, `actual_units_approximate:
true`). The last reading is the newer of a `get_quota` refresh and the
`remaining_quota` of the last reply this process handled. This assumes a
reply's `remaining_quota` is the tenant's figure when XSIAM produced the reply.

When that reading is below the reply's figure, for example an older reply
handled after a newer one from an overlapping query, the guard reports no
`actual_units` for it, never 0. The engagement log then records the session's
own drop since its previous reply when there is one, else the estimate's high
bound, flagged `units_estimated`.

The figure leans towards recording too much:

- Spend by anything else on the tenant between the two readings lands in it:
  other API clients (playbooks, SOC tooling) and other gateway processes,
  including processes working the same case. Each process measures from its
  own last reading, so gateway processes that share a case each book the
  other's spend: two stdio gateways alternating 1-unit queries record about 2
  units per query after their first, and a case can reach its budget before
  the tenant has spent that much. Work one case from one gateway process, or
  lower `COST_GUARD_QUOTA_STALE_SECONDS` where `get_quota` reports the
  remaining quota, to narrow the gap.
- Two queries that overlap in one process are each measured from the reading
  before their own reply, so they share the drop between them; the split is
  not exact.
- An older reply handled after a newer one moves the reading back up, so the
  next query's drop can include units the newer reply already booked.

One limit can record too little. If XSIAM charges a running query before its
reply, and a reading lands in between (a `get_quota` refresh for another call,
or another query's reply priced by its own `query_cost`), the running query is
measured from that later reading and the part charged before it is missed.

The reserve does not use recorded spend at all. It is checked against this
process's latest reading of XSIAM's remaining quota, less its own debits and
in-flight estimates. That reading can be up to
`COST_GUARD_QUOTA_STALE_SECONDS` old, so the reserve can lag spend by other
processes and API clients by that long.

Every result carries `quota`: `estimate_units`, `estimate_class`,
`estimate_band`, `actual_units` (from `query_cost`, else the drop in
`remaining_quota`; see [Measured cost](#measured-cost)), `actual_units_source`,
`actual_units_approximate`, `debited_units` (the estimate held against a
timed-out query), `session_spent_units`, `cached`, `approved`,
`approval_method`, and this gateway process's view of the quota position:
`remaining_units` today (the last XSIAM reading less this process's own debits),
`remaining_source` (`get_quota` or `query_result`), `remaining_age_seconds` (age
of that reading, up to `COST_GUARD_QUOTA_STALE_SECONDS` and older when a refresh
failed), `local_debit_units`, `reserve_units` (the mode's reserve),
`inflight_units` (estimates of this process's queries still running),
`usable_units` (remaining less the reserve and in-flight estimates),
`low_quota_warning_units`, and a fixed `quota_view` note saying the figures are
estimates. With more than one gateway process or other API clients on the tenant,
the figures can be too high until the next XSIAM reading; the reserve check uses
the same figures. When usable units fall below that
threshold the block adds a fixed `low_quota_warning`; when the remaining quota is
unknown it adds `remaining_unknown`, naming what would make it known.
`get_engagement` returns the same position as `tenant_quota`, and
`get_xql_query_quota` as `quota_position`. The figures are numbers and fixed text
only; no tool can change the reserve at run time. A principal allowed
`get_engagement` but not `get_xql_query_quota` (such as the Tier1 example below)
still sees these quota figures through `tenant_quota` and every result's `quota`
block, and `get_engagement` reads `get_quota` when the figure is stale.

| Variable | Default | Description |
| --- | --- | --- |
| `COST_GUARD_ENABLED` | `true` | Apply the cache and the refusal rules. The timeframe requirement and timeout ceiling apply either way. |
| `COST_GUARD_UNIT_BANDS` | `{"light":[0.001,0.5],"medium":[0.05,2.5],"heavy":[2,9],"extreme":[5,32]}` | Unit band per class. Decisions use the high bound. |
| `COST_GUARD_DATASET_TIERS` | `{"xdr_data":"heavy","xdr_*":"heavy","*_story":"heavy","auth_logs":"heavy","amazon_aws_raw":"heavy","msft_azure_raw":"heavy","google_gcp_*":"heavy","panw_ngfw_traffic_raw":"medium","panw_ngfw_url_raw":"medium","msft_azure_flowlogs_raw":"medium","xql_query_center_history":"light"}` | Dataset name or `*` glob to `light`, `medium`, or `heavy`. Exact names win over globs. |
| `COST_GUARD_DEFAULT_TIER` | `medium` | Tier for datasets the catalogue and tier map do not list. |
| `COST_GUARD_SELECTIVE_FIELDS` | `agent_hostname,agent_id,endpoint_id,endpoint_name,host_name,hostname` | Fields whose positive equality scopes a heavy dataset to hosts. |
| `COST_GUARD_PARTITION_FIELDS` | `event_type` | Fields whose positive equality, or `in` list of at most two values, narrows a heavy dataset to a slice of its rows. Empty disables the credit. |
| `COST_GUARD_HOST_FIELDS` | `{"xdr_data":"agent_hostname"}` | Field used by the host-filter alternative per heavy dataset. |
| `COST_GUARD_CHEAPER_DATASETS` | `{"amazon_aws_raw":["cloud_audit_logs"],"msft_azure_raw":["cloud_audit_logs"]}` | Cheaper datasets for the same question. Catalogue datasets in the same domain that the principal's policy lists are added. |
| `COST_GUARD_APPROVAL_THRESHOLD_UNITS` | `1.0` | Approval threshold used only if the engagement mode policy cannot be read. Matches the unset mode. |
| `COST_GUARD_RESERVE_UNITS` | `20.0` | Reserve used only if the engagement mode policy cannot be read. Matches the unset mode. |
| `COST_GUARD_APPROVAL_DAILY_CAP_UNITS` | `10.0` | Units one principal may approve per UTC day with the `approval` argument. `0` disables the argument, including for timeout extensions. Elicitation approvals are not capped. |
| `COST_GUARD_DAILY_QUOTA_UNITS` | `0` | The tenant's daily API budget, used with `get_quota`'s `daily_used_quota` when that reply has no `remaining_quota`. `0` means unknown. `license_quota` is never used, because tenants report it either as an annual total or as a daily allowance. |
| `COST_GUARD_QUOTA_STALE_SECONDS` | `300` | Age after which the last observed `remaining_quota` is refreshed from `get_quota`. |
| `COST_GUARD_LOW_QUOTA_WARNING_UNITS` | `0` | Usable units below which results carry `low_quota_warning`. `0` uses the highest unit band's upper bound (32 by default), so the warning appears before any query class can be refused by the reserve. |
| `COST_GUARD_ELICITATION_ENABLED` | `true` | Ask the analyst through MCP elicitation when the client supports it. |
| `COST_GUARD_ELICITATION_TIMEOUT_SECONDS` | `120` | Time to wait for an answer before treating the prompt as unanswered. |
| `COST_GUARD_LONG_SLOT_SECONDS` | `60` | Slot age that counts as long-running. |
| `COST_GUARD_LONG_SLOT_LIMIT` | `2` | Long-running slots that block new heavy queries. |
| `COST_GUARD_CACHE_TTL_SECONDS` | `600` | Result cache lifetime. `0` disables the cache. |
| `COST_GUARD_CACHE_MAX_ENTRIES` | `64` | Cached results kept per process, least recently used first out. |
| `XQL_TIMEOUT_CEILING_SECONDS` | `120` | Ceiling for any query timeout, including `execute_xql_query`'s `timeout`. |
| `XQL_TIMEOUT_APPROVED_CEILING_SECONDS` | `300` | Ceiling once the query is approved. An `approval` on a query below the threshold also lifts the ceiling, recorded with zero units. |

Quota readings and in-flight reservations are keyed by the XSIAM API URL, so
every credential profile shares them. Cache entries, approval totals, quota
readings, reservations, and slot timings live in the gateway process. Each
replica keeps its own, so N replicas allow up to N times the approval cap and
can each admit queries against the same reserve; size the cap and reserve with
the replica count in mind.

## Endpoint script execution

Off by default. When on, three tools run a script from the XSIAM agent script
library on named endpoints and read the result: `list_endpoint_scripts`,
`run_endpoint_script` and `get_endpoint_script_run`. See
[Security Model](SECURITY_MODEL.md#endpoint-script-execution) for every rule.

XSIAM prerequisites:

- The API key's role needs permission to run agent scripts. Use a separate key
  through the credential broker so query-only groups keep a key without that
  permission.
- The script must already be in the tenant's script library. The gateway never
  uploads a script and never runs code passed in a request.
- Copy each script's uid from the library into `SCRIPT_RUN_ALLOWED_SCRIPTS`.
  Scripts XSIAM marks high risk are refused even when listed.
- The same key must be able to read endpoints: every endpoint id is looked up
  before approval.

A run needs all of these:

1. `SCRIPT_RUN_ENABLED=true`.
2. `TOOL_ACCESS_POLICY` grants the tool, and the principal is in a group named
   in `SCRIPT_RUN_GROUPS`. A `*` tool grant alone is not enough, and
   `SCRIPT_RUN_GROUPS` has no wildcard.
3. The engagement mode is `incident_response` or `threat_hunt`.
4. The script uid is on `SCRIPT_RUN_ALLOWED_SCRIPTS`, not high risk, and
   unchanged if it is pinned.
5. An explicit list of endpoint ids within `SCRIPT_RUN_MAX_ENDPOINTS`, every
   one known to XSIAM.
6. A stated reason and the analyst's approval, for every run.
7. Room under both daily caps.
8. A usable run ledger, when `SCRIPT_RUN_STATE_DIR` is set.

```bash
SCRIPT_RUN_ENABLED=true
SCRIPT_RUN_GROUPS=Responders
SCRIPT_RUN_ALLOWED_SCRIPTS='{"0a1b2c3d4e5f60718293a4b5c6d7e8f9":1800000000000}'
SCRIPT_RUN_STATE_DIR=/var/lib/cortex-mcp/script-state
SCRIPT_RUN_RESULTS_DIR=/var/lib/cortex-mcp/script-results
```

| Variable | Default | Description |
| --- | --- | --- |
| `SCRIPT_RUN_ENABLED` | `false` | Master switch. When false the three tools are not registered, not listed, and refused on call. |
| `SCRIPT_RUN_GROUPS` | empty | Comma-separated groups allowed to use `run_endpoint_script` and `get_endpoint_script_run`, checked in addition to `TOOL_ACCESS_POLICY`. Empty grants nobody. |
| `SCRIPT_RUN_ALLOWED_SCRIPTS` | `[]` | Scripts that may run: a JSON list of uids, or a JSON object mapping each uid to the script's `modification_date` (or `null` for no pin). Empty means nothing can run. An invalid value stops startup when the feature is on. |
| `SCRIPT_RUN_MAX_ENDPOINTS` | `30` | Endpoints per run after de-duplication; valid range 1-200. 200 is a hard ceiling. |
| `SCRIPT_RUN_DAILY_MAX_RUNS` | `5` | Runs one principal may submit per UTC day. `0` blocks every run. |
| `SCRIPT_RUN_DAILY_MAX_ENDPOINTS` | `100` | Endpoints one principal may target per UTC day, summed over runs. |
| `SCRIPT_RUN_ELICITATION_ENABLED` | `true` | Ask the analyst through MCP elicitation when the client supports it. |
| `SCRIPT_RUN_ELICITATION_TIMEOUT_SECONDS` | `120` | Time to wait for an answer before treating the prompt as unanswered. |
| `SCRIPT_RUN_MAX_OUTPUT_BYTES_PER_ENDPOINT` | `8192` | Bytes of standard output and returned values returned per endpoint. Each returned value is charged its key name and its serialised size, numbers and booleans included; a value that does not fit is omitted and counted in `returned_values_omitted`. |
| `SCRIPT_RUN_MAX_OUTPUT_BYTES` | `65536` | Bytes of script output returned per call, over all endpoints. |
| `SCRIPT_RUN_API_TIMEOUT_SECONDS` | `30` | Deadline for each XSIAM call this feature makes; valid range 1-300. |
| `SCRIPT_RUN_STATE_DIR` | empty | Absolute directory for the durable run ledger, `script_runs.json`. Same rules as `SCRIPT_RUN_RESULTS_DIR`. Empty keeps run records and daily counts in memory only. |
| `SCRIPT_RUN_RECORD_RETENTION_DAYS` | `30` | Age after which a run record is dropped; valid range 1-3650. At most 1000 records are kept, fewer when the ledger file reaches its size budget. |
| `SCRIPT_RUN_RESULTS_DIR` | empty | Absolute directory for retrieved files on the gateway host. Must not be a symbolic link, inside the repository, or inside a git working tree. Created owner-only; an existing directory open to group or others is refused. Empty disables file retrieval. XSIAM's download link is on the public API host and needs the API key, so retrieval uses the same key as the run, sent only to the host in `CORTEX_MCP_PAPI_URL`. |
| `SCRIPT_RUN_MAX_FILE_BYTES` | `52428800` | Largest retrieved-files zip the gateway will save. |
| `SCRIPT_RUN_ALLOW_FOREIGN_ACTIONS` | `false` | Let `get_endpoint_script_run` read any script action in the tenant, including runs started in the console. |

Limits fixed in code: script timeout 1 to 3600 seconds (default 600), at most
20 parameters, parameter strings up to 500 characters, reason up to 500
characters, files for at most 5 endpoints per call, a 300-second deadline per
file download, pending approvals kept 15 minutes (at most 256), and 50 runs per
listing.

### Approval

When the client supports elicitation the gateway asks the analyst directly and
only an accepted prompt approves. A declined prompt refuses the run
(`approval_declined`); a cancelled, timed-out or failed prompt refuses it too
(`approval_cancelled`) and never falls back to the `approval` argument, which
the model could write itself. Either way any pending approval for the request
is withdrawn. Without elicitation the `approval` argument is required: the
analyst's own typed words, stored only as a SHA-256. These rules apply to
endpoint scripts, file retrieval and response actions alike.

The prompt and the `approval_required` refusal show everything, with nothing
shortened: the script name and uid, every endpoint as `name (id), status`,
every parameter as `name = value` with the whole value, the timeout, and the
reason. Strings are quoted. A backslash and a double quote are escaped, and
control characters, direction overrides, zero-width and other format
characters, and unusual spaces are written as visible escapes such as `\n` or
`\u202e`, never removed. Two different values therefore never look the same,
and a value cannot start a new line in the prompt. With the largest allowed
run, 200 endpoints and 20 parameters of 500 characters, the prompt is long;
keep `SCRIPT_RUN_MAX_ENDPOINTS` at a size an analyst can read.

A typed approval is bound to exactly what was shown. It is accepted only when
this gateway process has already refused the same request with
`approval_required` for the same principal: same script uid and
`modification_date` as XSIAM reported it, same set of endpoint ids, same
parameters, same timeout, same reason. The first call is always refused, even
if it carries an approval. The pending entry is used once and expires after 15
minutes. Changing any of those needs a new refusal and a new approval.

After the approval, and immediately before the run is sent, the gateway reads
the script again. If its `modification_date` is no longer the one shown, if
XSIAM now marks it high risk, if a pin no longer matches, or if it cannot be
read, the run is refused, nothing is sent, and the attempt is not counted. This
covers a script edited while an approval prompt is open.

### Pinning a script version

An allow-listed uid names a script, not its content. To pin the reviewed
version, use the object form and copy `modification_date` from
`list_endpoint_scripts`:

```bash
SCRIPT_RUN_ALLOWED_SCRIPTS='{"0a1b2c3d4e5f60718293a4b5c6d7e8f9":1800000000000}'
```

In a shell, keep the single quotes: without them the shell removes the inner
double quotes and the value is no longer JSON. In a `.env` file read by the
gateway or passed with `docker --env-file`, write the JSON without surrounding
quotes, as `.env.example` does.

If XSIAM later reports a different date, or none, the run is refused with rule
`script_changed` until an operator reviews the script and updates the pin.

### Run ledger

A script action can take days to finish: offline endpoints pick it up when
they reconnect. Set `SCRIPT_RUN_STATE_DIR` so the gateway still knows its runs
after a restart.

With the directory set, one file, `script_runs.json`, holds every run record
(action id, a hash of the owner, script uid and name, endpoint ids and names,
start time, approval method, request hash) and each principal's daily counts.
The daily caps then hold across restarts. The run is counted and saved before
the request goes to XSIAM, and the action id is added after the reply. The file
is replaced atomically, owner-only, and never holds parameter values, the
approval text, or the reason.

The file stays under a 6 MiB write budget, below the 8 MiB the gateway will
read back, so the gateway never writes a ledger it would then refuse. Stored
script and endpoint names are cut at 128 characters. When the budget is
reached, the oldest records that already have an action id are dropped first.
Daily counts are always kept, and a run still waiting for XSIAM's answer is
never dropped. If the ledger still cannot fit, the write fails and the run is
refused before anything is sent.

The gateway fails closed. If the directory is invalid, or the file is
unreadable, malformed, a symbolic link, or open to group or others, new runs
are refused with rule `state_unavailable`, and so are listing and reads of
actions the process does not already hold. The message says why. An operator
must repair or remove the file. If the action id cannot be saved after a
successful submit, the action id is still returned with a warning.

With the directory empty, records and counts live in memory only. A restart
loses the records and resets the daily caps, so the caps can be bypassed by
restarting the gateway. Earlier runs stay visible in the XSIAM Action Center.

`get_endpoint_script_run` with no `action_id` lists the caller's own recorded
runs, newest first, at most 50. A run whose outcome is unknown is listed
without an action id.

The ledger file belongs to one gateway process. Do not point two replicas at
the same directory: give each its own, or use a shared store. Each replica
keeps its own counts, so N replicas allow up to N times the daily caps.

### Timeouts and submission outcome

Every XSIAM call the feature makes has its own deadline,
`SCRIPT_RUN_API_TIMEOUT_SECONDS`. A script or endpoint lookup that does not
answer refuses the run.

Once `run_script` has been sent, the run is reported as not executed
(`executed: false`) only when XSIAM's own response says so:

- a 4xx reply, including authentication and permission errors;
- a well-formed reply that reports failure and names no action.

The record is then removed. Everything else is reported as submitted with
outcome unknown (`executed: "unknown"`), because the action may be running:

- no answer before the deadline, or a lost connection;
- any 5xx, which a proxy can return after XSIAM started the action;
- a reply that cannot be decoded, or that names no action without reporting
  failure;
- a reply that names an action and also reports failure. The action id is
  kept and returned.

An unknown outcome keeps its record, without an action id unless XSIAM gave
one, so it stays in the caller's run list. The analyst should check the Action
Center before submitting again. Either way the attempt counts against the
daily caps.

## Triage tools

`get_case_details` and `get_alert_playbook_run` are read-only and always
registered; grant them through `TOOL_ACCESS_POLICY` like any other tool. They
work with a read-only API key.

- `get_case_details` calls `incidents/get_incident_extra_data` and returns a
  fixed field allowlist per alert (at most 50 alerts, command lines cut to 2048
  characters, other fields to 1024) and up to 100 file artifacts.
  `alerts_omitted_at_least` is a lower bound on the case's alerts not returned,
  and `alerts_complete` is `false` when alerts are known to be missing, `true`
  only when XSIAM's `total_count` equals the alerts returned, and otherwise
  `null` (unknown). XSIAM does not document whether `total_count` counts the
  whole case under `alerts_limit`, so the gateway never infers more. The same
  pair is returned for file artifacts. Ask again with a larger `max_alerts`
  when the list may be incomplete.
- `get_alert_playbook_run` calls `GET /xsoar/public/v1/inv-playbook/<alert id>`
  and returns the tasks that ran (at most 200, sub-playbooks three levels
  deep). With `include_war_room=true` it also calls
  `POST /xsoar/public/v1/investigation/<alert id>` and returns at most 20
  entries of 500 characters each.

Both use `SCRIPT_RUN_API_TIMEOUT_SECONDS` as the deadline for each XSIAM call.

## Endpoint file retrieval

Off by default. When on, `retrieve_endpoint_files` copies named files off one
endpoint with XSIAM file retrieval and saves them on the gateway host. See
[Security Model](SECURITY_MODEL.md#endpoint-file-retrieval).

XSIAM prerequisites: the API key's role needs permission for file retrieval
and to read endpoints. Use a separate key through the credential broker so that
query-only groups keep a read-only key.

A retrieval needs all of these:

1. `FILE_RETRIEVAL_ENABLED=true` and a valid `FILE_RETRIEVAL_RESULTS_DIR`.
2. `TOOL_ACCESS_POLICY` grants the tool, and the principal is in a group named
   in `FILE_RETRIEVAL_GROUPS`. A `*` grant alone is not enough.
3. The engagement mode is `incident_response` or `threat_hunt`.
4. One endpoint id known to XSIAM with a Windows, Linux or macOS platform.
5. Exact absolute paths, at most `FILE_RETRIEVAL_MAX_PATHS`, none on the deny
   list.
6. A stated reason and the analyst's approval, for every action.
7. Room under `FILE_RETRIEVAL_DAILY_MAX_ACTIONS`.

```bash
FILE_RETRIEVAL_ENABLED=true
FILE_RETRIEVAL_GROUPS=Responders
FILE_RETRIEVAL_RESULTS_DIR=/var/lib/cortex-mcp/file-results
FILE_RETRIEVAL_DENIED_PATHS='["*/appdata/local/acme/secrets/*"]'
```

| Variable | Default | Description |
| --- | --- | --- |
| `FILE_RETRIEVAL_ENABLED` | `false` | Master switch. When false the tool is not registered, not listed, and refused on call. |
| `FILE_RETRIEVAL_GROUPS` | empty | Comma-separated groups allowed to use the tool, in addition to `TOOL_ACCESS_POLICY`. Empty grants nobody. |
| `FILE_RETRIEVAL_RESULTS_DIR` | empty | Absolute directory for retrieved zips. Same rules as `SCRIPT_RUN_RESULTS_DIR`: not a link, not in the repository or any git working tree, owner-only. Required when the feature is on; startup fails without it. |
| `FILE_RETRIEVAL_MAX_PATHS` | `10` | Paths per action after de-duplication; valid range 1-20. |
| `FILE_RETRIEVAL_MAX_FILE_BYTES` | `52428800` | Largest zip saved, and the budget for hashing its members. |
| `FILE_RETRIEVAL_DENIED_PATHS` | `[]` | JSON list of extra glob patterns refused, matched case-insensitively with `\` written as `/`. Adds to the built-in list (SAM, SECURITY and SYSTEM hives on any drive, `ntds.dit`, DPAPI keys, `MachineKeys` and other crypto key containers, Credential Manager and Vault, `.ssh`, `.gnupg`, `.aws`, `.azure`, `.kube`, `.docker/config.json`, `.git-credentials`, `.netrc`, `.pgpass`, `*.keytab`, browser profiles, keychains, `/etc/shadow*`, `/etc/gshadow*`, `/etc/sudoers*`, SSH host keys, the same under `/private/etc`, the macOS `dslocal` directory, LSASS dumps; see `docs/SECURITY_MODEL.md`); it cannot remove from it. An invalid value refuses every retrieval. |
| `FILE_RETRIEVAL_DAILY_MAX_ACTIONS` | `10` | Actions one principal may start per UTC day. `0` blocks every retrieval. |

Approval uses the same rules, store, 15-minute window and elicitation settings
(`SCRIPT_RUN_ELICITATION_ENABLED`, `SCRIPT_RUN_ELICITATION_TIMEOUT_SECONDS`) as
endpoint scripts. Without elicitation the gateway cannot tell an analyst's typed
approval from text the model wrote; enable elicitation on clients that support
it (see `docs/SECURITY_MODEL.md`, Approval without elicitation). Paths must use
the style of the endpoint's platform (`C:\...` on Windows, `/...` on Linux and
macOS). Call the tool with only `action_id` for status; once the
action completes, the same call downloads the zip and returns its local path,
size and SHA-256, and each member's name, size and SHA-256. Every member is read
in memory, never extracted, and CRC-checked. A download that is not a readable
zip, has more than 40 members, has an encrypted or unsupported member, or expands beyond `FILE_RETRIEVAL_MAX_FILE_BYTES`
of uncompressed bytes cannot be fully checked, so it is reported as failed and
never replaces a result already saved.
Action records and daily counts are kept in memory only, so a restart clears
them; the action remains in the XSIAM Action Center. At most 1000 actions are
held; only those whose files were saved are retired to make room, and when every
held action is still waiting, new retrievals are refused (`action_capacity`).

## Response actions

Off by default. Nine features add tools that change state in the tenant. Each
has its own master switch and group list; when a switch is off its tools are
not registered, not listed, and refused on call. Containment and its undo are
separate features, so an operator can let a group isolate without letting it
release, or block hashes without allowing them. See
[Security Model](SECURITY_MODEL.md#response-actions).

| Feature | Tool | XSIAM call |
| --- | --- | --- |
| `ENDPOINT_ISOLATION` | `isolate_endpoint` | `endpoints/isolate` |
| `ENDPOINT_RELEASE` | `unisolate_endpoint` | `endpoints/unisolate` |
| `FILE_QUARANTINE` | `quarantine_file` | `endpoints/quarantine` |
| `FILE_RESTORE` | `restore_file` | `endpoints/restore` |
| `HASH_BLOCKLIST` | `block_hash` | `hash_exceptions/blocklist` |
| `HASH_ALLOWLIST` | `allow_hash` | `hash_exceptions/allowlist` |
| `ENDPOINT_SCAN` | `scan_endpoint` | `endpoints/scan` |
| `CASE_UPDATE` | `update_case` | `case/update/{case_id}` |
| `ALERT_UPDATE` | `update_alert` | `issue/{alert_id}`, one request per alert |

`get_endpoint_action_status` (`actions/get_action_status`) is registered while
any feature that returns an action id is on (isolation, release, quarantine,
restore, scan), for members of the groups of a feature that is on. It reports
only actions this gateway process started for the same principal; records are
in memory, so after a restart use the XSIAM Action Center.

### Prerequisites

When any response feature is on, startup fails unless all of these hold, and
each call is refused (`audit_required`, `credential_unavailable`) if they stop
holding:

- `AUDIT_LOG_ENABLED=true` and `AUDIT_LOG_FAIL_CLOSED=true`. Every write emits
  an audit event before the XSIAM call and is not made if that event cannot be
  emitted; that guarantee needs fail-closed audit.
- `AUDIT_LOG_XSIAM_HTTP_COLLECTOR_ENABLED=true` with
  `AUDIT_LOG_XSIAM_HTTP_COLLECTOR_URL` and `AUDIT_LOG_XSIAM_HTTP_COLLECTOR_API_KEY`.
  Fail-closed audit can only refuse a call when the export fails; the process
  log never refuses a write, so without the collector the guarantee is empty.
  `RESPONSE_ACTION_ALLOW_PROCESS_LOG_AUDIT=true` accepts process-log-only audit
  instead (startup logs a warning).
- `XSIAM_CREDENTIAL_BROKER_ENABLED=true` and
  `RESPONSE_ACTION_CREDENTIAL_PROFILE` set to the `profile_name` (or group key)
  of a complete entry in `XSIAM_CREDENTIAL_PROFILES` marked
  `"write_capable": true`. The gateway cannot tell a read-only key from a
  write key without calling XSIAM, so it does not probe: an unmarked profile,
  or a name that matches more than one entry, is refused. The marker is the
  operator's statement that the key was provisioned with the response-action
  permissions; a key that lacks them still fails at XSIAM. Every response action,
  including its lookups and status reads, uses that profile's key, whatever the
  caller's groups are; the read-only default key is never used. The key needs
  the response-action, case and issue permissions of the features you turn on,
  plus read access to endpoints, cases and issues for the approval preview.

| Variable | Default | Description |
| --- | --- | --- |
| `RESPONSE_ACTION_CREDENTIAL_PROFILE` | empty | Name of the credential profile used by every response action; it must be marked `"write_capable": true` and match exactly one entry. Required when any response feature is on. |
| `RESPONSE_ACTION_ALLOW_PROCESS_LOG_AUDIT` | `false` | Accept response actions audited only to the process log, without the XSIAM HTTP collector. Fail-closed audit cannot then stop an action whose event is lost. |
| `RESPONSE_ACTION_DENIED_ENDPOINT_NAMES` | `[]` | JSON list of glob patterns matched case-insensitively against the endpoint name XSIAM reports, for example `["dc*", "*-dc-*"]` for domain controllers. A match, or an endpoint with no name while the list is not empty, refuses `isolate_endpoint`, `quarantine_file` and `restore_file`. Release is not blocked, so a denied endpoint can always be brought back. An invalid value refuses those tools and fails startup. |

### Every call

1. The feature's `<FEATURE>_ENABLED=true`.
2. `TOOL_ACCESS_POLICY` grants the tool, and the principal is in a group named
   in `<FEATURE>_GROUPS`. A `*` grant alone is not enough.
3. The engagement mode is `incident_response` or `threat_hunt`, and the mode
   policy (`heavy_tools_hidden`) does not hide the tool.
4. Arguments within the per-call cap and allowlists below, and a `reason`.
5. The analyst's approval, for every call, under the [approval](#approval)
   rules: an accepted elicitation prompt where the client supports it,
   otherwise a typed `approval` on an identical repeat call within 15 minutes.
6. Room under the feature's `<FEATURE>_DAILY_MAX_ACTIONS` (per principal per UTC
   day, in memory, reserved before the pre-call audit event).

Response action writes, `run_endpoint_script` and `retrieve_endpoint_files`
are refused in `batch` input, where a call and its own approval could sit in
one file.

`SCRIPT_RUN_API_TIMEOUT_SECONDS` is the deadline for each XSIAM call. A call
that may have reached XSIAM but whose answer is lost is reported with
`executed: "unknown"`; check XSIAM before trying again.

Example for a `Security` group with every feature on:

```bash
TOOL_ACCESS_POLICY='{"Security": ["*"]}'
AUDIT_LOG_ENABLED=true
AUDIT_LOG_FAIL_CLOSED=true
AUDIT_LOG_XSIAM_HTTP_COLLECTOR_ENABLED=true
AUDIT_LOG_XSIAM_HTTP_COLLECTOR_URL=https://api-tenant.example.com/logs/v1/event
# AUDIT_LOG_XSIAM_HTTP_COLLECTOR_API_KEY: inject at start.
XSIAM_CREDENTIAL_BROKER_ENABLED=true
# The write key sits under a group key no principal holds, so no member of Security gets it for
# an ordinary read. Security has its own read-only profile.
XSIAM_CREDENTIAL_PROFILES='{"Security": {"api_key_env": "XSIAM_READ_KEY", "api_key_id_env": "XSIAM_READ_KEY_ID", "profile_name": "security-read", "priority": 10}, "_response-writer": {"api_key_env": "XSIAM_RESPONDER_KEY", "api_key_id_env": "XSIAM_RESPONDER_KEY_ID", "profile_name": "responder", "write_capable": true, "priority": 90}}'
RESPONSE_ACTION_CREDENTIAL_PROFILE=responder
RESPONSE_ACTION_DENIED_ENDPOINT_NAMES='["dc*"]'
ENDPOINT_ISOLATION_ENABLED=true
ENDPOINT_ISOLATION_GROUPS=Security
ENDPOINT_RELEASE_ENABLED=true
ENDPOINT_RELEASE_GROUPS=Security
FILE_QUARANTINE_ENABLED=true
FILE_QUARANTINE_GROUPS=Security
FILE_RESTORE_ENABLED=true
FILE_RESTORE_GROUPS=Security
HASH_BLOCKLIST_ENABLED=true
HASH_BLOCKLIST_GROUPS=Security
HASH_ALLOWLIST_ENABLED=true
HASH_ALLOWLIST_GROUPS=Security
ENDPOINT_SCAN_ENABLED=true
ENDPOINT_SCAN_GROUPS=Security
CASE_UPDATE_ENABLED=true
CASE_UPDATE_GROUPS=Security
ALERT_UPDATE_ENABLED=true
ALERT_UPDATE_GROUPS=Security
```

### Endpoint isolation and release

| Variable | Default | Description |
| --- | --- | --- |
| `ENDPOINT_ISOLATION_ENABLED` | `false` | Master switch for `isolate_endpoint`. |
| `ENDPOINT_ISOLATION_GROUPS` | empty | Comma-separated groups allowed, in addition to `TOOL_ACCESS_POLICY`. Empty grants nobody. |
| `ENDPOINT_ISOLATION_MAX_ENDPOINTS` | `1` | Endpoints per call; valid range 1-10. |
| `ENDPOINT_ISOLATION_DAILY_MAX_ACTIONS` | `5` | Calls per principal per UTC day. `0` blocks every call. |
| `ENDPOINT_RELEASE_ENABLED` | `false` | Master switch for `unisolate_endpoint`. |
| `ENDPOINT_RELEASE_GROUPS` | empty | Comma-separated groups allowed. Empty grants nobody. |
| `ENDPOINT_RELEASE_MAX_ENDPOINTS` | `1` | Endpoints per call; valid range 1-10. |
| `ENDPOINT_RELEASE_DAILY_MAX_ACTIONS` | `5` | Calls per principal per UTC day. |

Before approval the gateway reads each endpoint and shows its name, platform,
last-seen time, users (at most five) and isolation state. It refuses an
endpoint already in the requested state (`already_in_state`), one with an
isolation change pending (`isolation_pending`), and one whose `is_isolated`
value it does not recognise (`isolation_state_unknown`).

### File quarantine and restore

| Variable | Default | Description |
| --- | --- | --- |
| `FILE_QUARANTINE_ENABLED` | `false` | Master switch for `quarantine_file`. |
| `FILE_QUARANTINE_GROUPS` | empty | Comma-separated groups allowed. Empty grants nobody. |
| `FILE_QUARANTINE_MAX_ENDPOINTS` | `10` | Endpoints per call; valid range 1-100. |
| `FILE_QUARANTINE_DAILY_MAX_ACTIONS` | `10` | Calls per principal per UTC day. |
| `FILE_RESTORE_ENABLED` | `false` | Master switch for `restore_file`. |
| `FILE_RESTORE_GROUPS` | empty | Comma-separated groups allowed. Empty grants nobody. |
| `FILE_RESTORE_DAILY_MAX_ACTIONS` | `10` | Calls per principal per UTC day. `restore_file` always names exactly one endpoint, never the "every endpoint" form. |

`file_hash` must be SHA-256. `file_path` follows the file retrieval path rules
(exact, canonical, absolute), must match each endpoint's platform, and is
refused (`path_denied`) when it matches the file retrieval deny list (the
built-in list plus `FILE_RETRIEVAL_DENIED_PATHS`), so registry hives,
`ntds.dit`, key stores and the like cannot be quarantined.

### Hash block and allow lists

| Variable | Default | Description |
| --- | --- | --- |
| `HASH_BLOCKLIST_ENABLED` | `false` | Master switch for `block_hash`. |
| `HASH_BLOCKLIST_GROUPS` | empty | Comma-separated groups allowed. Empty grants nobody. |
| `HASH_BLOCKLIST_MAX_HASHES` | `10` | SHA-256 hashes per call after de-duplication; valid range 1-100. |
| `HASH_BLOCKLIST_DAILY_MAX_ACTIONS` | `10` | Calls per principal per UTC day. |
| `HASH_ALLOWLIST_ENABLED` | `false` | Master switch for `allow_hash`. |
| `HASH_ALLOWLIST_GROUPS` | empty | Comma-separated groups allowed. Empty grants nobody. |
| `HASH_ALLOWLIST_MAX_HASHES` | `10` | SHA-256 hashes per call; valid range 1-100. |
| `HASH_ALLOWLIST_DAILY_MAX_ACTIONS` | `10` | Calls per principal per UTC day. |

The reason is stored as the list entry's comment in XSIAM. Only an explicit
`true` from XSIAM counts as applied. XSIAM's public API has no lookup of a
WildFire verdict by hash alone, so the tools take an optional `case_id`: the
approval prompt then shows each file's name and WildFire verdict from that
case's file artifacts (`incidents/get_incident_extra_data`), and says
`not found` plainly for a hash the case does not hold or when no case is given.
The verdict field name (`file_wildfire_verdict`) comes from the API reference
and has not been confirmed on a tenant. If a file artifact lacks that field the
preview says `not in the XSIAM reply (field file_wildfire_verdict missing)` and
the gateway logs a warning, rather than showing an empty verdict.

### Endpoint scan

| Variable | Default | Description |
| --- | --- | --- |
| `ENDPOINT_SCAN_ENABLED` | `false` | Master switch for `scan_endpoint`. |
| `ENDPOINT_SCAN_GROUPS` | empty | Comma-separated groups allowed. Empty grants nobody. |
| `ENDPOINT_SCAN_MAX_ENDPOINTS` | `10` | Endpoints per call; valid range 1-100. The gateway always sends a named endpoint list, never `"all"`. |
| `ENDPOINT_SCAN_DAILY_MAX_ACTIONS` | `10` | Calls per principal per UTC day. |

### Case updates

| Variable | Default | Description |
| --- | --- | --- |
| `CASE_UPDATE_ENABLED` | `false` | Master switch for `update_case`. |
| `CASE_UPDATE_GROUPS` | empty | Comma-separated groups allowed. Empty grants nobody. |
| `CASE_UPDATE_ALLOWED_FIELDS` | all | Comma-separated subset of `status`, `resolve_reason`, `comment`, `assignee`. Any other name is refused at startup. |
| `CASE_UPDATE_ALLOWED_STATUSES` | `New,In Progress,Resolved` | Statuses accepted. You may narrow the list or add a tenant's custom status (letters, digits, space, `_`, `.`, `-`, at most 64 characters). |
| `CASE_UPDATE_ALLOWED_RESOLVE_REASONS` | XSIAM's six | `Resolved - Known Issue`, `Resolved - Duplicate Case`, `Resolved - False Positive`, `Resolved - Other`, `Resolved - True Positive`, `Resolved - Security Testing`. Narrow or add as for statuses. |
| `CASE_UPDATE_DAILY_MAX_ACTIONS` | `50` | Calls per principal per UTC day. |

One case per call. `status` maps to `status_progress`, `resolve_reason` to
`resolve_reason`, `comment` to `resolve_comment` and `assignee` (an email
address) to `assigned_user`. `Resolved` needs a `resolve_reason`; a reason or
comment without `Resolved` is refused. Severity, notes, team and custom fields
are never sent. The approval prompt shows the case's current name, status,
severity and assignee, read with `incidents/get_incident_extra_data`.

### Alert updates

| Variable | Default | Description |
| --- | --- | --- |
| `ALERT_UPDATE_ENABLED` | `false` | Master switch for `update_alert`. |
| `ALERT_UPDATE_GROUPS` | empty | Comma-separated groups allowed. Empty grants nobody. |
| `ALERT_UPDATE_ALLOWED_FIELDS` | all | Comma-separated subset of `status`, `resolve_reason`, `comment`. |
| `ALERT_UPDATE_ALLOWED_STATUSES` | `New,In Progress,Resolved` | As for cases. |
| `ALERT_UPDATE_ALLOWED_RESOLVE_REASONS` | XSIAM's ten | `Resolved - Threat Handled`, `Known Issue`, `Duplicate Issue`, `False Positive`, `Other`, `True Positive`, `Security Testing`, `Risk Accepted`, `Fixed`, `Dismissed` (each prefixed `Resolved - `). |
| `ALERT_UPDATE_MAX_ALERTS` | `10` | Alerts per call; valid range 1-100. |
| `ALERT_UPDATE_DAILY_MAX_ACTIONS` | `50` | Calls per principal per UTC day. |

Before approval the gateway reads each alert with `issue/search` (filter on
`id`) and shows its name, severity, current status and hosts (`asset_names`);
an id XSIAM does not return is refused (`alert_unknown`). XSIAM's issue update
API takes one alert per request and has no assignee field, so `update_alert`
sets status, resolution reason (`status_resolution_reason`) and comment
(`status_resolution_comment`) only. The gateway sends one request per alert in
order and stops at the first failure; each alert is reported as `updated`,
`rejected`, `unknown` or `not_sent`.

The hosts field name (`asset_names`) comes from the API reference and has not
been confirmed on a tenant. If an alert lacks that field the preview says
`hosts: not in the XSIAM reply (field asset_names missing)` (and `hosts_note`
in the returned alert) and the gateway logs a warning; an empty list still
reads `none reported`. To confirm both names read-only, call `update_alert`
and `block_hash` (with a `case_id`) and decline the approval prompt (or, for a
client without elicitation, stop after the first call, which returns the
preview with `approval_required`): nothing is written.

## XSIAM Credential Broker

The gateway does not dynamically create per-user XSIAM API keys. Instead, set
up role-scoped XSIAM API keys in advance and reference their environment
variable names:

```bash
export XSIAM_CREDENTIAL_BROKER_ENABLED=true
export XSIAM_CREDENTIAL_PROFILES='{
  "Tier1": {
    "priority": 10,
    "profile_name": "tier1-readonly",
    "api_key_env": "XSIAM_T1_KEY",
    "api_key_id_env": "XSIAM_T1_KEY_ID"
  },
  "Security": {
    "profile_name": "security-analyst",
    "api_key_env": "XSIAM_SEC_KEY",
    "api_key_id_env": "XSIAM_SEC_KEY_ID"
  }
}'
```

Inject the key values at start from your secret manager or credential store
(see [Secrets And API Keys](SECRETS.md)), with 1Password that is one `op://`
line per variable in `.env.op`.
If the broker is enabled and no profile matches the verified principal, tool
execution fails closed. When several groups match, the lowest numeric
`priority` wins; group claim order is not trusted as authorization policy.
`write_capable` (boolean, default `false`) marks the profile provisioned for
writes; only a marked profile can be named by
`RESPONSE_ACTION_CREDENTIAL_PROFILE`.

## Audit Logging

| Variable | Default | Description |
| --- | --- | --- |
| `AUDIT_LOG_ENABLED` | `true` | Emit structured audit events for tool calls. |
| `AUDIT_LOG_EMIT_START_EVENTS` | `true` | Emit a start event before the tool runs. |
| `AUDIT_LOG_INCLUDE_QUERY_TEXT` | `false` | Include raw XQL query text instead of hashes only. |
| `AUDIT_LOG_FAIL_CLOSED` | `false` | Fail tool calls if audit export fails. |
| `AUDIT_LOG_XSIAM_HTTP_COLLECTOR_ENABLED` | `false` | Forward audit events to a Cortex XSIAM HTTP Log Collector. |
| `AUDIT_LOG_XSIAM_HTTP_COLLECTOR_URL` | empty | Collector URL, for example `https://api-tenant/logs/v1/event`. |
| `AUDIT_LOG_XSIAM_HTTP_COLLECTOR_API_KEY` | empty | HTTP collector API key. |
| `AUDIT_LOG_XSIAM_HTTP_COLLECTOR_TIMEOUT_SECONDS` | `10` | Export timeout. |

Keep `AUDIT_LOG_INCLUDE_QUERY_TEXT=false` unless full query retention has been
approved. Query hashes are logged by default.

## Tenant Pack And Learning

Learning runs in two processes: gateway observers append to a journal, and the
learner (`python -m learner`, run by a timer) is the single writer of fact files.
See [Learning](LEARNING.md) for the design, schedules and deployment.

| Variable | Default | Description |
| --- | --- | --- |
| `TENANT_PACK_DIR` | empty | Absolute path of the private tenant pack, outside the repository. Empty disables learning. |
| `LEARNING_ENABLED` | `true` | Kill switch: `false` stops the observers and the learner. Revert requests are still accepted. |
| `LEARNING_SCHEMA_TTL_DAYS` | `30` | Expiry of schema, enum and absent-field facts without a confirmation. |
| `LEARNING_COST_TTL_DAYS` | `90` | Expiry of cost, timing and helper-usage facts without a confirmation. |
| `LEARNING_MAX_ENTRIES_PER_KIND` | `5000` | Cap per fact kind; new entries beyond it are refused, not evicted. |
| `LEARNING_COST_MIN_OBSERVATIONS` | `3` | Observations before the cost guard hook returns a learned cost. |
| `LEARNING_ADMIN_GROUPS` | `Admin` | Groups allowed to revert, pin or unpin facts with `revert_learned`, independent of `TOOL_ACCESS_POLICY`. |
| `LEARNING_VERIFY_MIN_CONFIRMATIONS` | `5` | Confirmations since the last contradiction before a fact is verified automatically. |
| `LEARNING_VERIFY_MIN_ENGAGEMENTS` | `3` | Distinct engagements those confirmations must come from. |
| `LEARNING_VERIFY_MIN_DAYS` | `7` | Days the confirmations must span. |
| `LEARNING_JOURNAL_MAX_BYTES` | `67108864` | Largest journal file per gateway process per day. |
| `LEARNING_RESULT_CACHE_ENABLED` | `false` | Cache bounded results of a case's tool calls for replay. Cached rows are tenant data. |
| `LEARNING_RESULT_MAX_BYTES` | `262144` | Largest single tool result kept in the replay cache. |
| `LEARNING_RESULT_CACHE_MAX_BYTES` | `5242880` | Replay cache size per case. |
| `LEARNER_PRINCIPAL_ID` | `learning-service` | Principal the learner queries XSIAM as. |
| `LEARNER_GROUPS` | `learner` | Groups of the learner principal for dataset policy, tool policy and the credential broker. |
| `LEARNER_DAILY_UNIT_CAP` | `0.5` | Units the learner may spend per UTC day. |
| `LEARNER_RESERVE_UNITS` | `20` | The learner skips queries when remaining units are below this; keep it equal to the cost guard's automation reserve. |
| `LEARNER_DAILY_QUOTA_UNITS` | `0` | Daily units for the reserve check; `0` derives them from the annual licence quota. |
| `LEARNER_ENGAGEMENT_CLOSE_SLA_MINUTES` | `15` | Closed engagements should be processed within this; run the learner at least this often. |
| `LEARNER_ENGAGEMENT_IDLE_HOURS` | `24` | Inactivity after which an open engagement is processed. |
| `LEARNER_NIGHTLY_UTC` | `13:30` | Nightly expiry and cost recalibration, `HH:MM` UTC. |
| `LEARNER_WEEKLY_UTC` | `MON 20:00` | Weekly digest, replay scoring and step mining, weekday and `HH:MM` UTC. |
| `LEARNER_RECALIBRATION_MAX_IDS` | `100` | Query ids looked up in `xql_query_center_history` per night. |

The default `TOOL_ACCESS_POLICY` grants `get_learned_facts` to `SOC` and `Tier1`;
`learning_digest` and `revert_learned` are reached only through `*` grants. It
also grants the `learner` group `query_dataset` and `discover_log_fields`, and the
default `LOG_SEARCH_DATASET_POLICY` grants `learner` only
`xql_query_center_history`. Members of `LEARNING_ADMIN_GROUPS` also need a dataset
policy that covers the facts they revert.

## Intent Labelling Pilot

Read only by `python -m intents`, never by the gateway or the learner. See
[Learning](LEARNING.md#intent-labelling-pilot). `TENANT_PACK_DIR` and
`LEARNING_ENABLED` apply too. There is no default provider: with the first three
unset, `python -m intents label` refuses to run. `INTENT_PROVIDER_KIND=bedrock`
needs only `INTENT_PROVIDER_MODEL`, see
[Amazon Bedrock](LEARNING.md#amazon-bedrock).

| Variable | Default | Description |
| --- | --- | --- |
| `INTENT_PROVIDER_ENDPOINT` | empty | Full URL of a chat-completions JSON endpoint. HTTPS, or HTTP to a loopback address. |
| `INTENT_PROVIDER_MODEL` | empty | Model name to send. |
| `INTENT_PROVIDER_API_KEY` | empty | Credential. Required unless the endpoint is on loopback. Inject it at run time rather than storing it in `.env`. |
| `INTENT_PROVIDER_AUTH_HEADER` | `Authorization` | Header for the credential. `Authorization` sends `Bearer <key>`; any other header sends the key as written. |
| `INTENT_PROVIDER_EXTRA_BODY` | `{}` | JSON object merged into each request, for example `{"max_tokens": 800}`. Cannot replace `model` or `messages`. |
| `INTENT_PROVIDER_TIMEOUT_SECONDS` | `120` | Read timeout per call. |
| `INTENT_PROVIDER_KIND` | `chat_completions` | Adapter: `chat_completions` (the settings above) or `bedrock` (Amazon Bedrock Converse API). With `bedrock`, `INTENT_PROVIDER_ENDPOINT` and `INTENT_PROVIDER_API_KEY` must be empty, `INTENT_PROVIDER_MODEL` must be an Anthropic Claude model or inference profile id such as `au.anthropic.claude-opus-5-5` (ARNs are refused), and `INTENT_PROVIDER_EXTRA_BODY` may hold only `max_tokens` (default `4096`), `temperature`, `top_p` and `stop_sequences`. |
| `INTENT_BEDROCK_REGION` | `ap-southeast-2` | Bedrock region. The endpoint follows from it; there is no URL setting. |
| `INTENT_BEDROCK_ROLE_ARN` | empty | Optional IAM role to assume for Bedrock calls. Source credentials come from the default chain (the ECS task role, for example); no static key is configured. Assumed on the first call and refreshed before it expires. |
| `INTENT_BEDROCK_SESSION_NAME` | `cortex-xsiam-intents` | Role session name, visible in CloudTrail in the role's account. 2 to 64 characters of `A-Za-z0-9+=,.@_-`. |
| `INTENT_KEEP_LITERALS` | `ip,host` | Literal types sent as written: `ip`, `host`, `user`, `email`, `hash`, `uuid`, `number`, `duration`, `time`, `term`. All others become type tokens. Adding `term` sends free-text search terms, which can hold anything a person typed. |
| `INTENT_SESSION_GAP_MINUTES` | `30` | Time between two of a person's queries that starts a new session. |

### Skill Proposals

Read only by `python -m intents propose`, which uses the provider settings above. See
[Learning](LEARNING.md#skill-proposals). The floors stop a gate being switched off
by setting it to zero.

| Variable | Default | Description |
| --- | --- | --- |
| `PROPOSAL_MIN_ENGAGEMENTS` | `5` | Recorded engagements with cached results needed before anything is sent, and engagements a candidate must be replayed on to pass. 2 to 100. |
| `PROPOSAL_MIN_MARGIN` | `0.1` | Fraction by which a candidate must beat the recorded totals on at least one of facts reached, units or cache misses. 0.01 to 1. |
| `PROPOSAL_MAX_MODEL_CALLS` | `2` | Model calls per run. 1 to 20. |
| `PROPOSAL_MAX_INPUT_CHARS` | `40000` | Largest prompt (system and user text) per call. Engagements that do not fit are left out and counted. 4000 to 400000. |
| `PROPOSAL_EXPIRY_DAYS` | `30` | Days until a stored candidate expires. 1 to 180. |

## Example Role Policies

[`docs/examples/enterprise-role-policy.env`](examples/enterprise-role-policy.env)
is a copyable policy for six common roles. It sets `TOOL_ACCESS_POLICY`,
`LOG_SEARCH_DATASET_POLICY`, `RAW_XQL_PRIVILEGED_GROUPS`, `SCRIPT_RUN_GROUPS`,
`FILE_RETRIEVAL_GROUPS` and `XSIAM_CREDENTIAL_PROFILES`, with synthetic group
names to replace with your own. It leaves `SCRIPT_RUN_ENABLED` and
`FILE_RETRIEVAL_ENABLED` off, as they are by default: set them to `true` to give
`SOC-Tier2` those tools, after the settings in their own sections. It sets no
response action feature.

- Use it with an identity mode that supplies groups. Leave
  `LOG_SEARCH_DEFAULT_GROUPS` empty and never set it to one of these roles: with
  `MCP_IDENTITY_AUTH_MODE=none` every caller would get that role.
- The policies replace the defaults whole, including the `learner` group's
  grants. If you run the learner, add its entries as described in
  [Learner principal and quota](LEARNING.md#learner-principal-and-quota);
  without them nightly recalibration and the history backfill fail closed.
- The file uses python-dotenv's multi-line quoted values, which
  `docker --env-file` does not accept; put each JSON value on one line for it.

| Role (group) | Used for | Tools | Datasets | Raw XQL | Script runs and file retrieval |
| --- | --- | --- | --- | --- | --- |
| `SOC-Tier1` | First-line triage with typed queries | Triage set (24) | Short list (5) | No | No |
| `SOC-Tier2` | Incident response on endpoints | Triage set plus asset reads and endpoint tools (33) | Wider list (10) | No | Yes, once switched on |
| `SOC-Hunter` | Hypothesis-driven hunting | Triage set plus asset reads and vulnerabilities (29) | Hunting list (14) | No | No |
| `Platform-Admin` | Gateway and detection engineering | All, except the endpoint tools that need a gate group | All | Yes | No |
| `GRC-Auditor` | Read-only review of cases and the caller's own engagement log | Case and engagement reads (6) | None | No | No |
| `svc-soc-automation` | Scheduled log-source health checks | Fixed health and query tools (6) | Ingestion health (2) | No | No |

The counts are the number of tools or datasets the example names for the role.
The suite in `tests/test_enterprise_role_policies.py` loads the example file and
checks each cell of this table, along with:

- The exact tools each role can list and call, and the tools it is refused, in
  every engagement mode. Modes only remove tools; none grants a role anything
  its groups deny.
- Datasets: a role may query only the datasets it lists, and `*` is not a
  dataset it can name. Only `Platform-Admin` holds `*`.
- Raw XQL (`execute_xql_query`) needs a group in `RAW_XQL_PRIVILEGED_GROUPS`,
  the tool grant and a `*` dataset grant. Only `Platform-Admin` has all three,
  and the tool is hidden in `operations` and `unset` mode.
- `run_endpoint_script`, `get_endpoint_script_run` and `retrieve_endpoint_files`
  need a group in `SCRIPT_RUN_GROUPS` or `FILE_RETRIEVAL_GROUPS`. `Platform-Admin`
  holds `*` and is still refused; only `SOC-Tier2` can use them, and only in
  `incident_response` or `threat_hunt`. The suite switches both features on to
  test this.
- A principal with no group, or only groups the policy does not name, gets
  nothing, including credentials. Group names are case-sensitive.
- A principal in two roles gets the union of both roles' tools and datasets and
  nothing more. For credentials the lowest `priority` number wins, so the
  example gives the broadest key the lowest number.
- Adding `*` to a low-privilege role changes the tools the role can reach and
  fails the suite. Adding a role to a gate group is caught by the test that pins
  the gate groups; a gate group alone grants nothing without the tool grant,
  and the two together widen the role and fail the suite.

`GRC-Auditor` holds `get_engagement_log`, which returns only the caller's own
cases (tested in `tests/test_engagement.py`,
`test_case_store_resumes_scope_in_a_new_session_and_is_principal_scoped`). The
role has no `set_engagement` or `record_fact`, so its own log stays empty:
reviewing other people's activity needs the audit log, not this tool. To change
a role, edit the example file and update the expectations in the test in the
same pull request.

### Response actions and these roles

The example leaves all nine response action features off (`isolate_endpoint`,
`unisolate_endpoint`, `quarantine_file`, `restore_file`, `block_hash`,
`allow_hash`, `scan_endpoint`, `update_case`, `update_alert`, and
`get_endpoint_action_status` with them). A `*` tool grant never reaches them:
with every feature on and no `<FEATURE>_GROUPS` set, `Platform-Admin` is refused
with rule `group_required` in every mode, and the suite asserts that for every
role and pair of roles. To enable one:

- Name only the responder group in `<FEATURE>_GROUPS`, and add the tool names
  to that same group's list in `TOOL_ACCESS_POLICY`. The tool grant and the
  feature group are checked separately and may come from different groups: if
  `<FEATURE>_GROUPS=SOC-Tier2` and Tier 2's list does not name the tool, a
  principal in both `SOC-Tier2` and `Platform-Admin` can use it although
  neither role can alone. The suite pins this.
- Put the write-capable key under a group key no principal holds, for example
  `_response-writer`, and point `RESPONSE_ACTION_CREDENTIAL_PROFILE` at its
  `profile_name`. Under a real group, the broker would hand that write key to
  every member of the group for ordinary reads, and with broadest-key-first
  priorities to members of other roles too. Do not reuse `admin` or `tier2` as
  the write profile.
- Mark that profile `"write_capable": true`. Startup refuses a response action
  whose profile is not marked, and the whole gateway then fails to start.
- Response actions also need `AUDIT_LOG_ENABLED=true`,
  `AUDIT_LOG_FAIL_CLOSED=true` and the collector export
  (`AUDIT_LOG_XSIAM_HTTP_COLLECTOR_ENABLED=true` with its URL and key), with
  `RESPONSE_ACTION_ALLOW_PROCESS_LOG_AUDIT` left `false`; see
  [Response actions](#response-actions).

## Example `.env`

Non-secret settings only, the key, key id and cursor secret are injected at
start (see [Secrets And API Keys](SECRETS.md)).

```bash
CORTEX_MCP_PAPI_URL=https://api-your-xsiam-tenant.example
# CORTEX_MCP_PAPI_AUTH_HEADER and CORTEX_MCP_PAPI_AUTH_ID: injected at start,
# never written here.
MCP_TRANSPORT=streamable-http
MCP_IDENTITY_AUTH_MODE=entra
ENTRA_TENANT_ID=replace-with-tenant-id
ENTRA_AUDIENCE=api://your-mcp-app-registration
LOG_SEARCH_DATASET_POLICY={"Security":["*"],"Tier1":["xdr_data"]}
TOOL_ACCESS_POLICY={"Security":["*"],"Tier1":["get_dataset_query_guidance","find_datasets","resolve_entity","firewall_traffic","firewall_verdict","entity_activity","dataset_health","threat_intel_lookup","coverage_gap","list_log_datasets","discover_log_fields","query_dataset","continue_dataset_query","set_engagement","get_engagement","record_fact","get_engagement_log"]}
RAW_XQL_PRIVILEGED_GROUPS=Security,Admin
ENGAGEMENT_STORE_DIR=/var/lib/cortex-mcp/engagements
# DATASET_QUERY_CURSOR_SECRET: a long random value, injected the same way.
AUDIT_LOG_ENABLED=true
AUDIT_LOG_XSIAM_HTTP_COLLECTOR_ENABLED=false
```

## Production Notes

- Inject API credentials at start from a secret manager or credential store,
  see [Secrets And API Keys](SECRETS.md).
- Rotate API keys regularly.
- Use separate credentials for development and production tenants.
- Use role-scoped XSIAM API keys through the credential broker for shared HTTP
  deployments.
- Do not expose HTTP transport without incoming authentication.
- Keep audit logging enabled for security testing and production pilots.
- Export audit events to Cortex XSIAM or another durable SIEM/log system.
- An AI gateway such as Portkey or LiteLLM is optional. Use one when it is part
  of your enterprise AI control plane; otherwise validate Entra ID tokens
  directly in the MCP server.
