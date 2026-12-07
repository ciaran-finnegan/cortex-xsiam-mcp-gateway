# Upgrading

How to move a deployed gateway to a newer version, what state it keeps, how to
go back, and which behaviour changes an operator needs to know about.

The project is in alpha. [Release Process](RELEASES.md) says APIs and
configuration may change between releases, and nothing promises compatibility
until a stable release. Read the [changelog](../CHANGELOG.md) for every upgrade.
This page adds a procedure and a summary of the changes since the last tagged
release.

## Versions

Versions are semantic tags, `v0.2.0-alpha.1` for an alpha, `v0.1.0-beta.1` for a
beta and `v0.1.0` for a stable release. The Python package uses the PEP 440
form, `0.2.0a1` for `v0.2.0-alpha.1` ([Release Process](RELEASES.md#versioning)).
Tags that contain `alpha`, `beta` or `rc` are marked as prereleases.

The last tag is `v0.2.0-alpha.1`. The `main` branch is ahead of it, and its
changes are listed under "Unreleased" in the changelog. When a release is
tagged, its notes replace that heading. Until then, pin an image to a commit of
`main` that you have tested, not to a moving branch.

There is no rule yet that says what a minor or patch release may change. Treat
every release as able to change settings, tools and stored files.

## Before you upgrade

1. Read the changelog entries between your version and the target. Then read
   [Behaviour changes since v0.2.0-alpha.1](#behaviour-changes-since-v020-alpha1)
   below.
2. Compare settings. Your configuration may lack new settings, and a custom
   `TOOL_ACCESS_POLICY` will not include new tools. Compare `.env.example` and
   [Configuration](CONFIGURATION.md) between the two versions.
3. Copy the state directories (see [What state lives where](#what-state-lives-where)).
   You need the copy for a rollback.
4. Upgrade a non-production gateway first, against a non-production tenant, and
   run your own clients against it. The behaviour changes below can make a
   query that ran before fail.
5. Check that the audit export, and anything that reads the audit dataset, copes
   with new event types and fields ([Audit changes](#audit-changes)).

## Procedure

The gateway runs as one process ([Deployment Examples](DEPLOYMENT_EXAMPLES.md#exactly-one-replica)),
so an upgrade has a short gap. Stop the old process, then start the new one.
Do not run both against the same state directories.

1. Build and test the new image. Tag it with the version or commit.
2. Add the new settings you want. Leave the rest at their defaults, and read
   what the defaults do.
3. Copy the state directories.
4. Replace the running gateway with the new image: `docker compose up -d`
   with the new tag, a Kubernetes Deployment with strategy `Recreate`, or an ECS
   service with `minimumHealthyPercent` 0.
5. Read the first lines of the log. The gateway exits with status 1 on an invalid
   setting, and logs warnings for `COST_GUARD_DAILY_QUOTA_UNITS=0` and for a
   missing `TENANT_PACK_DIR`.
6. Call `/ping/` (it needs no identity). It shows that the process is up, nothing
   more.
7. Run an authenticated client against it: list the tools, call
   `get_engagement`, and run one cheap `query_dataset`. Confirm that the audit
   events arrive in the log and in the XSIAM dataset.
8. If you run the learner, run `python -m learner canary` after the new image is
   rolled out ([Learning](LEARNING.md#schedules)).
9. Keep the old image and the state copy until you are satisfied.

Clients must reconnect: MCP sessions end when the process stops. Open
continuation cursors survive a restart only when `DATASET_QUERY_CURSOR_SECRET`
is unchanged, and they expire after `DATASET_QUERY_CURSOR_TTL_SECONDS` (900 s by
default). Do not change the secret during an upgrade.

## What state lives where

| State | Where | Survives a restart | Survives an upgrade |
| --- | --- | --- | --- |
| Result cache, approval totals, quota readings, reservations, slot timings, pending approvals | Gateway process memory | No | No |
| Gateway replay (nonce) cache | Gateway process memory | No | No |
| Engagement session record (mode, scope, facts, session query log) | FastMCP session state; the code configures no persistent store (not checked in FastMCP) | No | No |
| Continuation cursors | Encrypted tokens held by the client | Yes, with the same `DATASET_QUERY_CURSOR_SECRET`, until the TTL | Not across a cursor format change: cursor version 1 became 2, and the gateway refuses other versions |
| Case files | `ENGAGEMENT_STORE_DIR` | Yes | Yes, if the files keep their format ([Formats](#file-formats)) |
| Run ledger, `script_runs.json` | `SCRIPT_RUN_STATE_DIR` | Yes | Yes, same condition. Without the directory, records and daily caps reset on a restart |
| Retrieved script and file zips | `SCRIPT_RUN_RESULTS_DIR`, `FILE_RETRIEVAL_RESULTS_DIR` | Yes | Yes |
| File retrieval action records and daily counts | Memory only | No | No |
| Learned facts, journal, learner state, replay cache, intent labels | `TENANT_PACK_DIR` | Yes | Yes, if the files keep their format |
| Catalogue overlay | The file at `DATASET_CATALOGUE_OVERLAY_PATH` | Yes | Yes. An invalid overlay stops the start |
| Audit events | Container log, and the XSIAM dataset behind the collector | As kept by those systems | Same |
| Settings and secrets | Your platform and secret store | n/a | n/a |

State in memory is rebuilt empty after an upgrade. The practical effect is that
the per-principal approval totals and daily caps that live in memory start again
from zero. Quota readings are re-read from XSIAM.

## Rollback

Rollback is putting the previous image back. The state and the settings need
care, and rollback can remove protections:

- **Take the state copy before the upgrade, and restore it on rollback.** The
  old build reads the same directories. I could not verify that an older build
  accepts files that a newer one wrote (for example a case file with a `spend`
  field). A restored copy avoids the question.
- **An older build ignores settings it does not know.** The settings class uses
  `extra="ignore"`. A control that the old build lacks is not enforced, and
  nothing warns you. Rolling back to `v0.2.0-alpha.1` removes the cost guard,
  the session budget, the engagement modes, and every group gate on the script
  and file tools, because that build has none of them.
- **Identity mode `api_key` does not exist in `v0.2.0-alpha.1`.** There,
  `MCP_IDENTITY_AUTH_MODE=api_key` is an invalid mode and every request is
  rejected: it fails closed. Change the mode in the settings you roll back with.
- **Tool policy.** An older build ignores tool names it does not know. A custom
  policy that names new tools stays valid.
- **Cursors** issued by one cursor version are refused by the other.
- Rolled-back audit events lack the newer fields and event types. Do not read a
  gap as an outage.
- Roll back the settings with the image, then repeat the checks in
  [Procedure](#procedure).

## Behaviour changes since v0.2.0-alpha.1

Everything below comes from the [changelog](../CHANGELOG.md) "Unreleased" section
and from `git log` of `main`, checked against `src/config/config.py` and the
other pages. The comparison is between the `v0.2.0-alpha.1` tag and the current
`main`. If you run an intermediate commit, read the changelog entries between.

### Settings

No new setting is needed to start the gateway. These new settings matter:

| Setting | Why it matters |
| --- | --- |
| `COST_GUARD_DAILY_QUOTA_UNITS` | Set it to the tenant's daily budget. With the default `0` the gateway warns at start, and on a tenant whose `get_quota` reply has no `remaining_quota`, heavy queries are refused until a light query reports the remaining quota. |
| `TENANT_PACK_DIR` | Empty means learning is off and cost estimates are seed values. The gateway warns at start. The pack needs the learner process to be useful. |
| `ENGAGEMENT_STORE_DIR` | Empty keeps engagements in session state only. Set it for cases that outlive a session and for a session budget that follows a case. It must be absolute and outside any git working tree, or the start fails. |
| `MCP_API_KEYS` | Needed only for `MCP_IDENTITY_AUTH_MODE=api_key`. A malformed value stops the start. |
| `SCRIPT_RUN_ENABLED` and `SCRIPT_RUN_*` | Off by default. When on, an invalid allow-list or directory stops the start. |
| `FILE_RETRIEVAL_ENABLED` and `FILE_RETRIEVAL_*` | Off by default. When on, `FILE_RETRIEVAL_RESULTS_DIR` is required. |
| `RESPONSE_ACTION_CREDENTIAL_PROFILE`, `RESPONSE_ACTION_DENIED_ENDPOINT_NAMES` and the response action `*_ENABLED` settings | Off by default. Turning one on needs a separate credential profile marked `"write_capable": true`, `AUDIT_LOG_ENABLED=true`, `AUDIT_LOG_FAIL_CLOSED=true` and the XSIAM HTTP collector export (`AUDIT_LOG_XSIAM_HTTP_COLLECTOR_ENABLED=true` with URL and key, unless `RESPONSE_ACTION_ALLOW_PROCESS_LOG_AUDIT=true`), or the start fails. A deployment that already has response actions on must add the `write_capable` marker and the collector settings before upgrading. Leave them off unless the deployment needs containment. |
| `DATASET_CATALOGUE_OVERLAY_PATH`, `DATASET_HEALTH_EXPECTED_SOURCES` | Optional. An invalid overlay stops the start. |
| `COST_GUARD_*`, `XQL_TIMEOUT_CEILING_SECONDS`, `XQL_TIMEOUT_APPROVED_CEILING_SECONDS`, `XQL_START_RETRY_ATTEMPTS`, `XQL_START_RETRY_BACKOFF_SECONDS`, `XQL_ENUM_FIELDS` | New, with defaults that change behaviour (see below). |
| `LEARNING_*`, `LEARNER_*` | New. `LEARNING_ENABLED` defaults to `true`, but nothing happens without `TENANT_PACK_DIR`. |
| `ENGAGEMENT_MODE_POLICY`, `ENGAGEMENT_MAX_SCOPE_ITEMS` | New. The mode policy sets the approval threshold, session budget and reserve per mode. |

### Settings whose default changed

| Setting | Was | Now |
| --- | --- | --- |
| `LOG_SEARCH_DATASET_POLICY` | `Security`, `SOC` and `Tier1` | Adds `"learner": ["xql_query_center_history"]` |
| `TOOL_ACCESS_POLICY`, group `SOC` and `Tier1` | Guidance, dataset listing, field discovery, queries, quota, cases and issues tools | Adds `find_datasets`, `resolve_entity`, `firewall_traffic`, `firewall_verdict`, `entity_activity`, `dataset_health`, `threat_intel_lookup`, `coverage_gap`, `set_engagement`, `get_engagement`, `record_fact`, `get_engagement_log`, `get_learned_facts` |
| `TOOL_ACCESS_POLICY`, group `learner` | Not present | `query_dataset`, `discover_log_fields` |

I compared the two defaults in code. `Admin` and `Security` keep `*`. A custom
`TOOL_ACCESS_POLICY` or `LOG_SEARCH_DATASET_POLICY` is not changed for you. Add
the new tool names to every group that should use them, or a group cannot call
`set_engagement` and the helpers. A `*` grant picks up every new tool that is
registered, including the always-registered `get_case_details` and
`get_alert_playbook_run`, which the default `SOC` and `Tier1` lists do not
include. This includes any response action you enable; a `*` grant alone does
not let a caller use one (the feature's own `*_GROUPS` setting must also name
the group), but grant those tools only by explicit group.

### Tools added

All grants are through `TOOL_ACCESS_POLICY`.

| Tools | Note |
| --- | --- |
| `set_engagement`, `get_engagement`, `record_fact`, `get_engagement_log` | Engagement modes. [Engagement Modes](ENGAGEMENT_MODES.md) |
| `find_datasets`, `resolve_entity`, `firewall_traffic`, `firewall_verdict`, `entity_activity`, `dataset_health`, `threat_intel_lookup`, `coverage_gap` | Catalogue search and question-shaped helpers. [Investigation Helpers](INVESTIGATION_HELPERS.md) |
| `validate_xql` | Checks raw XQL without running it. Default policy gives it to `Admin` and `Security` through `*`. |
| `get_learned_facts`, `learning_digest`, `revert_learned` | Learning. `revert_learned` also needs `LEARNING_ADMIN_GROUPS`. |
| `get_case_details`, `get_alert_playbook_run` | Read-only triage, always registered. |
| `list_endpoint_scripts`, `run_endpoint_script`, `get_endpoint_script_run` | Off unless `SCRIPT_RUN_ENABLED=true`. Also need `SCRIPT_RUN_GROUPS`. |
| `retrieve_endpoint_files` | Off unless `FILE_RETRIEVAL_ENABLED=true`. Also needs `FILE_RETRIEVAL_GROUPS`. |
| `isolate_endpoint`, `unisolate_endpoint`, `quarantine_file`, `restore_file`, `block_hash`, `allow_hash`, `scan_endpoint`, `update_case`, `update_alert`, `get_endpoint_action_status` | Response actions. Each is off by default and not registered until its own setting is true: `ENDPOINT_ISOLATION_ENABLED`, `ENDPOINT_RELEASE_ENABLED`, `FILE_QUARANTINE_ENABLED`, `FILE_RESTORE_ENABLED`, `HASH_BLOCKLIST_ENABLED`, `HASH_ALLOWLIST_ENABLED`, `ENDPOINT_SCAN_ENABLED`, `CASE_UPDATE_ENABLED`, `ALERT_UPDATE_ENABLED`. Each also needs its own `*_GROUPS` setting. `get_endpoint_action_status` is registered when isolation, release, quarantine, restore or scan is on. All need `RESPONSE_ACTION_CREDENTIAL_PROFILE` (a profile marked `"write_capable": true`), `AUDIT_LOG_FAIL_CLOSED=true` and the collector audit export; without them they are refused. |

`list_log_datasets` gains `offset` paging. The `batch` command and the
`python -m learner` and `python -m intents` processes are new entry points, not
MCP tools.

### Rules that now refuse queries that used to run

The XQL cost guard is on by default (`COST_GUARD_ENABLED=true`) and applies to
raw, typed, discovery and helper queries.

| Change | Effect | Setting |
| --- | --- | --- |
| Every query tool requires a `timeframe`. | A call without one fails. There is no server default window. | `DATASET_QUERY_MAX_TIMEFRAME_MS` bounds it, also for `config timeframe = ...` in raw XQL. `config timeframe between ...` is rejected. |
| Rule `approval_required` | A query estimated above the mode's approval threshold needs the analyst's approval. | The mode policy: 5 units in `incident_response`, 3 in `threat_hunt`, 1 in `operations` and `unset`. |
| Rule `approval_declined`, `approval_cap` | A declined prompt is final. Approvals typed through the `approval` argument are capped per principal per UTC day. | `COST_GUARD_APPROVAL_DAILY_CAP_UNITS` (default `10.0`; `0` disables the argument). |
| Rule `reserve` | A query is refused when it would take the remaining quota below the reserve. Approval cannot override it. | The mode policy: 10 units in `incident_response`, 15 in `threat_hunt`, 20 in `operations` and `unset`. |
| Rule `budget` and rule `budget_unknown` | The mode's `session_budget_units` is now enforced. A query is refused when the budget is used up or even its low estimate would exceed it. A query whose high estimate would exceed it needs approval. An unreadable session record or case file refuses with `budget_unknown`, not by switching the budget off. | The mode policy: 25 units in `incident_response`, 15 in `threat_hunt`, 5 in `operations` and `unset`. |
| Rule `long_running_slots` | Heavy and extreme queries are refused while two queries have held a slot longer than 60 seconds. | `COST_GUARD_LONG_SLOT_LIMIT`, `COST_GUARD_LONG_SLOT_SECONDS`. |
| Query timeouts | Capped at 120 s, or 300 s once approved. | `XQL_TIMEOUT_CEILING_SECONDS`, `XQL_TIMEOUT_APPROVED_CEILING_SECONDS`. |
| Raw XQL hidden in two modes | `execute_xql_query` is hidden and refused in `operations` and in `unset`, which is every session until `set_engagement` runs. | `ENGAGEMENT_MODE_POLICY` `heavy_tools_hidden`. |
| Typed `contains` filters on `alerts.user_name`, `alerts.host_name` and array fields | Written as `to_string(<field>) contains ...`. `regex` and `not_regex` on those fields are refused. | None. |
| Raw XQL comments | Comments are removed before the terminal `| limit N` check, so a limit inside a comment no longer counts. | None. |

The mode defaults are the values in `DEFAULT_MODE_POLICY` in
`src/usecase/engagement.py`; `ENGAGEMENT_MODE_POLICY` overrides them per mode.
The default per-mode values show in [Engagement Modes](ENGAGEMENT_MODES.md#mode-policy-overrides)
and in the README.

Visible limit changes: a `query_dataset` page is capped at 999 rows or groups, not
1000, to leave a lookahead row. Row results now carry an exact `has_more`, `total_matches`
and, when a result is cut, an `incomplete_result_warning`. Every result carries a
`quota` block. A start of an XQL query that never reached XSIAM is retried once
(`XQL_START_RETRY_ATTEMPTS`). Upstream errors have a new shape,
`upstream_server_error`. The result cache serves identical queries from one
principal for 600 seconds (`COST_GUARD_CACHE_TTL_SECONDS`).

Clients and prompts that were written for `v0.2.0-alpha.1` need to send a
`timeframe` and handle `error: "cost_guard"` refusals. A refusal is not an error
to retry: it carries `alternatives`.

### Audit changes

New event types: `cortex_xsiam_mcp.cost_guard`, `cortex_xsiam_mcp.script_run`,
`cortex_xsiam_mcp.triage` and `cortex_xsiam_mcp.learning`, each with schema
version `1.0`. Tool invocation events gain `engagement.mode`, `engagement.case_id`
and `engagement.source`, `result.quota`, `xql_error_class`, `xql_upstream_error`,
`xql_start_attempts` and `helper_queries` ([Audit Logging](AUDIT_LOGGING.md)).
Events from the `batch` command carry a batch id. Queries or dashboards on the
audit dataset that expect only `tool_invocation` events need updating. There is
still no shipped XSIAM parser for these events (Roadmap, Beta).

### File formats

| Item | Change |
| --- | --- |
| Continuation cursor | Version 2 binds the engagement mode and case id. The gateway refuses a version 1 cursor with "Unsupported continuation cursor version". Cursors last 15 minutes by default, so the effect is that open pages fail once. |
| Case file (`ENGAGEMENT_STORE_DIR`) | The case store is new since `v0.2.0-alpha.1`. A later change adds a `spend` object (`units`, `query_count`) to the case file, so the session budget follows a case. A file without it is read from its query log. The file `version` stays `1`. Concurrent gateway processes use a `<case>.lock` file. |
| Tenant pack, cost table | Learned cost entries are keyed on the query's seed cost class as well as dataset, window and selectivity. An entry written before that key existed is used only as the dataset-level fallback, and can raise an estimate but not lower it below the seed band. New facts from `python -m learner backfill` have the source class `query_history_backfill`. |
| Tenant pack, new directories | `learned/`, `engagements/` (replay cache) and `intents/` (the intent labelling pilot) are created by the learner, the replay cache and `python -m intents`. Fact files carry `version: 1`. |
| Run ledger | `script_runs.json` with `version: 1`, in `SCRIPT_RUN_STATE_DIR`, new with script execution. |

I found no migration step in the code for any of these. A newer build reads what
it needs, and refuses an unreadable file instead of repairing it: a corrupt case
file gives `budget_unknown`, and a bad run ledger gives `state_unavailable`. Fix
or remove the file to continue.

## Next release notes

When a release is tagged, add a section here for the move to it, with the same
headings: settings, defaults, tools, refusals, audit and file formats. A section
only says what the changelog, the code or the docs confirm.
