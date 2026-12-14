# Default limits

These are the defaults the gateway ships with. Almost every one is an operator setting, so the deployment you are connected to may differ. **The reply in front of you is the authority**: a refusal names the limit it hit, `get_engagement` returns the mode policy in force (`mode_policy`), `get_xql_query_quota` and the `quota` block on each result give the quota position, and a continuation gives its own `expires_in_seconds`. Never quote a number from this file as the tenant's setting.

"Fixed" means the value is built into the gateway, not a setting.

## Typed queries

| Limit | Default | Unit | Setting |
|---|---|---|---|
| Rows or groups per query or page | 100 | rows | `DATASET_QUERY_MAX_ROWS` |
| Default `limit` of `query_dataset` | 25 | rows | fixed |
| Fields per query | 25 | fields | `DATASET_QUERY_MAX_FIELDS` |
| Filters per query | 20 | filters | `DATASET_QUERY_MAX_FILTERS` |
| Metrics per query | 8 | metrics | `DATASET_QUERY_MAX_METRICS` |
| Group-by fields per query | 5 | fields | `DATASET_QUERY_MAX_GROUP_FIELDS` |
| Response size | 65536 | bytes | `DATASET_QUERY_MAX_RESPONSE_BYTES` |
| Characters per cell | 2048 | characters | `DATASET_QUERY_MAX_CELL_CHARS` |
| Longest query window | 30 | days | `DATASET_QUERY_MAX_TIMEFRAME_MS` |
| Continuation cursor lifetime | 900 | seconds | `DATASET_QUERY_CURSOR_TTL_SECONDS` |

## Running XQL

| Limit | Default | Unit | Setting |
|---|---|---|---|
| Queries running at once (the setting can only lower it) | 4 | queries | `XQL_MAX_CONCURRENT_QUERIES` |
| Default query timeout | 60 | seconds | fixed |
| Timeout ceiling | 120 | seconds | `XQL_TIMEOUT_CEILING_SECONDS` |
| Timeout ceiling with approval | 300 | seconds | `XQL_TIMEOUT_APPROVED_CEILING_SECONDS` |

## Cost guard

| Limit | Default | Unit | Setting |
|---|---|---|---|
| Approved units per person per UTC day | 10 | units | `COST_GUARD_APPROVAL_DAILY_CAP_UNITS` |
| Long-running queries before new heavy ones are refused | 2 | queries | `COST_GUARD_LONG_SLOT_LIMIT` |
| A query counts as long-running after | 60 | seconds | `COST_GUARD_LONG_SLOT_SECONDS` |
| Identical query served from cache for | 600 | seconds | `COST_GUARD_CACHE_TTL_SECONDS` |
| Approval text length | 500 | characters | fixed |

## Engagement modes

`unset` uses the `operations` row. Units are XSIAM compute units. The suggested starting window is never applied: the query tools need a `timeframe`, and the helpers use `window_hours`. It is advice only: `get_dataset_query_guidance` and `mode_policy` report it, and `validate_xql` warns when a timeframe is longer.

| Limit | Default | Unit | Setting |
|---|---|---|---|
| `incident_response` suggested starting window (not applied) | 24 | hours | `ENGAGEMENT_MODE_POLICY` |
| `incident_response` approval threshold | 5 | units | `ENGAGEMENT_MODE_POLICY` |
| `incident_response` session budget | 25 | units | `ENGAGEMENT_MODE_POLICY` |
| `incident_response` reserve | 10 | units | `ENGAGEMENT_MODE_POLICY` |
| `threat_hunt` suggested starting window (not applied) | 168 | hours | `ENGAGEMENT_MODE_POLICY` |
| `threat_hunt` approval threshold | 3 | units | `ENGAGEMENT_MODE_POLICY` |
| `threat_hunt` session budget | 15 | units | `ENGAGEMENT_MODE_POLICY` |
| `threat_hunt` reserve | 15 | units | `ENGAGEMENT_MODE_POLICY` |
| `operations` suggested starting window (not applied) | 1 | hours | `ENGAGEMENT_MODE_POLICY` |
| `operations` approval threshold | 1 | units | `ENGAGEMENT_MODE_POLICY` |
| `operations` session budget | 5 | units | `ENGAGEMENT_MODE_POLICY` |
| `operations` reserve | 20 | units | `ENGAGEMENT_MODE_POLICY` |
| Items per scope list | 100 | items | `ENGAGEMENT_MAX_SCOPE_ITEMS` |
| Notes length | 2000 | characters | fixed |
| Fact value length | 1024 | characters | fixed |
| Queries `get_engagement_log` returns | 100 | queries | fixed |

## Discovery and helpers

| Limit | Default | Unit | Setting |
|---|---|---|---|
| Field discovery sample | 25 | rows | fixed |
| Largest field discovery sample | 100 | rows | fixed |
| Fields discovery returns | 75 | fields | fixed |
| Most fields discovery returns | 200 | fields | fixed |
| Default helper `window_hours` | 24 | hours | fixed |
| XQL queries per helper call | 30 | queries | fixed |
| Datasets `entity_activity` checks | 6 | datasets | fixed |
| Most datasets `entity_activity` checks | 8 | datasets | fixed |
| Hosts `coverage_gap` lists | 25 | hosts | fixed |
| Most hosts `coverage_gap` lists | 100 | hosts | fixed |
| `validate_xql` probe window | 1 | hours | fixed |
| `validate_xql` probe timeout | 30 | seconds | fixed |
| Limit `validate_xql` adds to a corrected query | 25 | rows | fixed |

## Actions that change state

All of these features are off by default. Each cap counts per person.

| Limit | Default | Unit | Setting |
|---|---|---|---|
| Reason length | 500 | characters | fixed |
| Approval window for a refused request | 900 | seconds | fixed |
| Endpoints per isolation | 1 | endpoints | `ENDPOINT_ISOLATION_MAX_ENDPOINTS` |
| Isolations per UTC day | 5 | calls | `ENDPOINT_ISOLATION_DAILY_MAX_ACTIONS` |
| Endpoints per release | 1 | endpoints | `ENDPOINT_RELEASE_MAX_ENDPOINTS` |
| Releases per UTC day | 5 | calls | `ENDPOINT_RELEASE_DAILY_MAX_ACTIONS` |
| Endpoints per quarantine | 10 | endpoints | `FILE_QUARANTINE_MAX_ENDPOINTS` |
| Quarantines per UTC day | 10 | calls | `FILE_QUARANTINE_DAILY_MAX_ACTIONS` |
| Restores per UTC day | 10 | calls | `FILE_RESTORE_DAILY_MAX_ACTIONS` |
| Hashes per block list call | 10 | hashes | `HASH_BLOCKLIST_MAX_HASHES` |
| Block list calls per UTC day | 10 | calls | `HASH_BLOCKLIST_DAILY_MAX_ACTIONS` |
| Hashes per allow list call | 10 | hashes | `HASH_ALLOWLIST_MAX_HASHES` |
| Allow list calls per UTC day | 10 | calls | `HASH_ALLOWLIST_DAILY_MAX_ACTIONS` |
| Endpoints per scan | 10 | endpoints | `ENDPOINT_SCAN_MAX_ENDPOINTS` |
| Scans per UTC day | 10 | calls | `ENDPOINT_SCAN_DAILY_MAX_ACTIONS` |
| Case updates per UTC day | 50 | calls | `CASE_UPDATE_DAILY_MAX_ACTIONS` |
| Alerts per alert update | 10 | alerts | `ALERT_UPDATE_MAX_ALERTS` |
| Alert updates per UTC day | 50 | calls | `ALERT_UPDATE_DAILY_MAX_ACTIONS` |
| Endpoints per script run | 30 | endpoints | `SCRIPT_RUN_MAX_ENDPOINTS` |
| Script runs per UTC day | 5 | runs | `SCRIPT_RUN_DAILY_MAX_RUNS` |
| Endpoints in script runs per UTC day | 100 | endpoints | `SCRIPT_RUN_DAILY_MAX_ENDPOINTS` |
| Paths per file retrieval | 10 | paths | `FILE_RETRIEVAL_MAX_PATHS` |
| File retrievals per UTC day | 10 | calls | `FILE_RETRIEVAL_DAILY_MAX_ACTIONS` |
