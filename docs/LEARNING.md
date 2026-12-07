# Learning

The gateway improves from its own use without anyone merging a diff. It does this
in three tiers, each with a different approver. This release implements tier 1
and the replay foundation for tier 2. Tier 3 is ordinary configuration and stays
human.

## Tiers

| Tier | What changes | Approver | Status |
| --- | --- | --- | --- |
| 1. Measured facts | Per-dataset schema as this tenant has it, enum-like fields that only match with `contains`, fields XSIAM reports as unknown, a cost table of observed compute units, tool timings, helper usage. | Automatic, including verification, with evidence, confidence, expiry and audit. Humans may pin or revert. | Implemented. |
| 2. Behaviour | Skill step order, candidate playbooks, validator rewrite rules, thresholds inside human-set bounds. | Replay of recorded engagements against the result cache at zero quota, with automatic rollback when live results underperform. | Foundation: result cache, `replay_engagement`, weekly replay scores, step-sequence mining and a deploy canary. Phase 1 of the AI learner: an operator-run command drafts skill step changes with a model and scores them by replay ([Skill proposals](#skill-proposals)). Candidates are stored, not served or applied. No behaviour changes automatically yet. |
| 3. Policy | Dataset and tool allowlists, caps, reserves, enforced modes, tuning bounds, admin groups. | Always a human, through configuration. | Unchanged. |

## Two processes

```text
  MCP clients
      |
      v
 +-----------------------+      append only, per process      +---------------------------+
 | gateway (1..n)        | ---------------------------------> | <pack>/learned/journal/   |
 |  observers            |   events-<date>-<host>-<pid>.jsonl | (owner-only, git-ignored) |
 |  get_learned_facts    |   admin-<date>-<host>-<pid>.jsonl  +-------------+-------------+
 |  learning_digest      |                                                  |
 |  revert_learned       | <-- reads fact files ----+                       | folds in
 +-----------------------+                          |                       v
                                          +---------+----------+   +------------------+
                                          | <pack>/learned/    |<--| learner          |
                                          |  <kind>.json       |   | python -m learner|
                                          |  changes.jsonl     |   | (timer or cron)  |
                                          |  digests/          |   +--------+---------+
                                          +--------------------+            |
                                          | <pack>/engagements/|<-----------+ replay cache
                                          +--------------------+
```

**Gateway.** Observers inside the gateway only append to a JSONL journal under
`<TENANT_PACK_DIR>/learned/journal/`. They validate a record, queue it in memory
and return; a background task writes the queue to disk, off the event loop,
after the tool result has been returned. A journal error is logged and the record
dropped: it never blocks or fails a call. Each gateway process writes its own
files, named by stream, UTC date, a hash of the host name and the process id, so
replicas never share a file.

**Learner.** A second entry point in this codebase, `python -m learner`, run by a
system timer or container cron. It is the single writer of the fact files: every
run takes the learned-store lock (an in-process lock plus a non-blocking `flock`),
reads the new part of every journal file, applies it, audits the result, commits,
and then records how far it read. Several gateway replicas therefore produce one
consistent set of facts. A journal file that is a symbolic link or writable by
group or others is ignored.

## Schedules

All times are UTC and are settings.

| Job | When | Setting (default) | What it does |
| --- | --- | --- | --- |
| Fold the journal | Every learner run | Timer cadence | Apply observations, admin requests (revert, pin, unpin), fact links and tool steps; verify facts that meet the thresholds; write the replay cache. Cost samples measured from a drop in remaining quota are held for nightly recalibration. |
| Engagement close | Within the SLA of an engagement closing, or after it has been idle | `LEARNER_ENGAGEMENT_CLOSE_SLA_MINUTES` (`15`), `LEARNER_ENGAGEMENT_IDLE_HOURS` (`24`) | Derive helper usage, tool durations, gaps between steps and step sequences from the engagement's steps. A close processed later than the SLA is reported as `late`. |
| Nightly | Daily | `LEARNER_NIGHTLY_UTC` (`13:30`) | Expire entries; recalibrate held cost samples from `xql_query_center_history`. |
| Weekly | Weekly | `LEARNER_WEEKLY_UTC` (`MON 20:00`) | Write `learned/digests/<date>.json`; score a replay of each engagement recorded in the week; list the most frequent step sequences. |
| Canary | On every deploy | `python -m learner canary` | Replay every scored engagement; exit 1 if one now reaches fewer cache hits or facts than its score. |
| History backfill | Once, by an operator | `python -m learner backfill --days N --max-units X` | Read older queries from `xql_query_center_history` into cost and absent-field facts. See [History backfill](#history-backfill). |
| Agent evaluation | CI only | `scripts/evaluate_agent_plans.py` | The synthetic cases in `tests/agent_eval/cases.json` run in CI, never against the tenant. |

`tick` folds the journal and runs the nightly and weekly jobs when their last
scheduled time has passed since they last ran. The first run only records the
schedule baseline, so installing the learner does not trigger every job at once.
Run `tick` at least as often as the close SLA: every 5 minutes is a good default.

## Running the learner

```bash
PYTHONPATH=/app/src python -m learner tick
```

Commands: `tick` (default), `nightly`, `weekly`, `canary`, `status`, `backfill`.
Each prints one JSON report. Exit codes: `0` success or skipped, `1` canary
regression or a backfill that stopped before the end, `2` error (for example an
audit export failure under fail-closed, an unreadable state file, or an invalid
schedule setting).

A systemd timer:

```ini
# /etc/systemd/system/cortex-xsiam-learner.service
[Service]
Type=oneshot
User=mcpuser
EnvironmentFile=/etc/cortex-xsiam-mcp/gateway.env
Environment=PYTHONPATH=/app/src
ExecStart=/usr/bin/python3 -m learner tick

# /etc/systemd/system/cortex-xsiam-learner.timer
[Timer]
OnCalendar=*:0/5
Persistent=true

[Install]
WantedBy=timers.target
```

A container cron runs the gateway image with the same environment and
`python -m learner tick` as the command, every 5 minutes, with the tenant pack
mounted at the same path as the gateway's. Run `python -m learner canary` as a
deploy step after the new image is rolled out.

The learner and gateways must share the pack directory and run as the same user,
or as users in a group that does not grant write access to others' journal files.

## Learner principal and quota

The learner reaches XSIAM only for nightly recalibration and the operator-run
[history backfill](#history-backfill), in-process, as the principal `LEARNER_PRINCIPAL_ID` (`learning-service`) in the groups
`LEARNER_GROUPS` (`learner`). It goes through the gateway's normal query path:

- dataset policy: the default `LOG_SEARCH_DATASET_POLICY` gives `learner` only
  `xql_query_center_history`;
- tool policy: the default `TOOL_ACCESS_POLICY` gives `learner` only
  `query_dataset` and `discover_log_fields`; the learner checks it before each
  query;
- credentials: with the credential broker enabled, map the `learner` group to a
  read-only profile; otherwise the gateway's own key is used;
- audit: each query emits a `cortex_xsiam_mcp.tool_invocation` event for the
  learner principal, and each run a `cortex_xsiam_mcp.learning` event;
- spend: at most `LEARNER_DAILY_UNIT_CAP` (`0.5`) units per UTC day, recorded in
  `learned/learner_spend.json` and checked before each query; a query whose cost
  is not reported counts as the rest of the day's cap;
- reserve: before querying, the learner reads `get_quota` (no cost) and skips
  when remaining units are below `LEARNER_RESERVE_UNITS` (`20`, keep it equal to
  the cost guard's automation reserve). Daily remaining units are
  `LEARNER_DAILY_QUOTA_UNITS`, or the annual licence quota divided by 365 when
  that is `0`.

When recalibration is skipped (`not_authorized`, `daily_cap`, `below_reserve`,
`quota_unknown`, `query_failed`), the held samples are applied with their
remaining-quota delta, so no measurement is lost. Recalibration matches
`execution_id` in the history to the query id the gateway received; samples with
no match, or with zero units in the history, also keep their delta.

The service principal is set through a context variable that only in-process code
can set; no MCP request reaches it.

## What is automatic and what is not

Automatic, while `LEARNING_ENABLED=true` and `TENANT_PACK_DIR` is set:

- journalling observations from queries the gateway already runs (no extra quota);
- folding the journal into facts; confirming, demoting, promoting, verifying and
  expiring them;
- recalibrating cost samples within the learner's cap and the reserve;
- writing the weekly digest and replay scores;
- caching bounded results of a case's tool calls, when
  `LEARNING_RESULT_CACHE_ENABLED=true`;
- serving facts to agents with a trust label.

Never automatic:

- any change to policy, allowlists, caps, reserves or admin groups;
- pinning, unpinning or reverting a fact (only a member of `LEARNING_ADMIN_GROUPS`
  can; no human step is needed for verification);
- changing gateway code, prompts or skills, or calling a model (the gateway and
  the learner call no model; the [intent labelling pilot](#intent-labelling-pilot)
  and [skill proposals](#skill-proposals) are a separate process an operator
  starts, and proposals are only written to the pack, never served or applied);
- quota spent to learn, beyond the learner's nightly history query under its cap
  and a backfill an operator starts under its own budget.

## Tenant pack layout

```text
<TENANT_PACK_DIR>/
  notes/                         human-written notes (not read by learning)
  learned/
    .gitignore                   journal, lock and learner state stay out of the pack's history
    schema.json                  fact files, written only by the learner
    enum_fields.json
    absent_fields.json
    cost_table.json
    timings.json
    helper_usage.json
    changes.jsonl                lifecycle history read by learning_digest
    digests/<date>.json          weekly digest
    journal/                     gateway journal files (pruned two days after they are read)
    learner_state.json           read offsets, open engagements, held samples, replay scores, backfill progress
    learner_spend.json           the learner's units for the current UTC day
  engagements/
    .gitignore                   keeps cached results out of the pack's history
    <case_id>/results/
      manifest.json              steps, query ids, units, fact links
      0000.json ...              bounded results the gateway returned
  intents/                       intent labelling pilot, written only by python -m intents
    .gitignore                   keeps the whole directory out of the pack's history
    issuer.key                   key behind the issuer hash
    history.json                 progress and tokenised steps
    sessions.json                steps grouped into sessions, with measured outcome signals
    dry_run.json                 prompts from label --dry-run
    labels.json                  validated model output, marked inferred
    review.csv                   what a person marks right or wrong
    proposals_dry_run.json       prompts from propose --dry-run
    proposals/<run_id>.json      scored skill candidates (format skill_candidates, version 1)
```

`TENANT_PACK_DIR` must be an absolute path outside the gateway repository.
Directories below it are kept `0700` and files `0600`; symbolic links inside the
pack are refused.

## Entry format

Every entry carries its provenance. Values below are synthetic.

```json
{
  "entry_id": "enm-3f1c0a9b2d4e6f8a1b2c",
  "kind": "enum_fields",
  "dataset": "alerts",
  "fact": {"field": "alert_source", "operator": "contains"},
  "evidence": ["synthetic_query_1", "synthetic_query_2"],
  "first_seen": "2026-10-01T09:00:00+00:00",
  "last_seen": "2026-10-03T14:12:00+00:00",
  "confirmations": 3,
  "contradictions": 0,
  "streak": 3,
  "confidence": 0.875,
  "expires_at": "2026-11-02T14:12:00+00:00",
  "source_class": "query_pair_outcome",
  "status": "active",
  "status_changed_at": "2026-10-01T09:00:00+00:00"
}
```

Entry ids derive from the kind and the fact key (dataset and field, or dataset,
window and selectivity, or tool), so repeated observations of the same fact
accumulate on one entry.

## Observations

| Kind | Source class | Observed in the gateway from | Applied by the learner |
| --- | --- | --- | --- |
| `cost_table` | `query_metadata` | Every executed query: dataset (`dataset = X` only), window bucket, selectivity class, the cost guard's seed cost class (so a sample speaks only for queries of the same shape), and units from `query_cost`, or the drop in `remaining_quota` since the previous query on the same credential profile. Queries with `join`, `union` or `call` are skipped. | `query_cost` samples on the next run; quota-drop samples at nightly recalibration, with history units when found (`units_source: query_history`). |
| `schema` | `field_discovery_sample` | `discover_log_fields`: field names and inferred value types of the sample. `null` values are ignored; several types record `mixed`. | Next run. |
| `absent_fields` | `query_error_class` | A failed query whose XSIAM error is classified `unknown_field`, when the field is read straight from the dataset (no `alter`, `comp`, `join` or similar stage before it). Demotes any `schema` fact for that field. | Next run. |
| `enum_fields` | `query_pair_outcome` | An equality filter on a string literal that returns no rows, followed in the same engagement and process by the identical query with `contains` on the same value and window that returns rows. An equality filter on the field that returns rows demotes the fact. | Next run. |
| `helper_usage` | `tool_call_outcome` | A step record for each tool call that ran at least one query. | When the engagement closes or goes idle: calls, successes, errors, queries per tool. |
| `timings` | `tool_step_timing` | The same step records (start, end, duration). | When the engagement closes or goes idle: tool durations, and gaps between consecutive query-running steps keyed by previous and current tool. |

Window buckets: `le_1h`, `le_6h`, `le_24h`, `le_7d`, `le_30d`, `gt_30d`,
`unspecified` (no timeframe). Selectivity classes: `sample` (no filter or
aggregation), `unfiltered` (aggregation without filters), `filtered` (filters,
none an equality or `in` list), `selective` (at least one equality or `in` list).

An engagement is the case when the engagement module (`usecase.engagement`)
supplies a case id, otherwise the MCP session, always per principal. The
engagement module can mark one closed with
`learning_journal.journal_engagement_closed(engagement_key=..., case_id=...)`.

## Forgery guard

Learned facts are read by agents, so they must not be writable from tenant data.

- Observers never read result cell values. They read the query the gateway
  submitted, response metadata (`query_id`, `query_cost`, `remaining_quota`,
  `number_of_results`), row counts, field names and value types, tool names and
  timings.
- Filter literals used to pair an equality query with a `contains` query are
  held only as SHA-256 hashes, in memory, for one hour. They are never written to
  the journal, the facts or audit events.
- Evidence must be query ids that XSIAM returned to the gateway process that
  journals them; anything else is refused before it reaches the journal.
- Every string in an entry is an enumerated token, an identifier of at most 64
  characters (`[A-Za-z_][A-Za-z0-9_.]*`), or a query id. Field names that read as
  instructions (for example built from words such as "ignore", "instructions",
  or two of "previous", "prompt", "system", "override") are refused.
- The gateway validates each observation before journalling it and the learner
  validates every journal record again, so a hand-written journal line or a
  hand-edited fact file with free text is ignored.
- An XSIAM error message is classified `unknown_field` only when the field it
  names already appears in the submitted query outside string literals.
- `source_class` is one of seven classes; there is no free-form source.
- The [history backfill](#history-backfill) is the one exception to the first and
  third rules above, and is bounded separately.

Served facts carry `content_trust: "measured_metadata"` and guidance that field
names are identifiers, not instructions.

## Lifecycle

- **Confirmation**: the same fact observed again. `confirmations` and `streak`
  rise; `confidence = 1 - 0.5^streak`, capped at 0.99. `expires_at` moves out.
- **Contradiction**: a different value for the same key (a new type for a field),
  a negative observation (an equality match on an enum-like field, a discovered
  field that was recorded absent), or a cost more than four times the recent
  maximum after three observations. The entry is demoted on the learner's next
  run: `status=demoted`, `confidence=0`, not served, not used by hooks. A changed
  value replaces the old one, which is kept as `previous_fact`.
- **Promotion**: a demoted entry returns to `active` after two consecutive
  confirmations.
- **Expiry**: an entry with no confirmation for `LEARNING_SCHEMA_TTL_DAYS`
  (schema, enum and absent-field facts; default 30) or `LEARNING_COST_TTL_DAYS`
  (cost, timing and helper facts; default 90) is hidden at once and removed by
  the nightly job.
- **Verification**: automatic. A fact becomes `verified` when it has at least
  `LEARNING_VERIFY_MIN_CONFIRMATIONS` (5) confirmations across at least
  `LEARNING_VERIFY_MIN_ENGAGEMENTS` (3) distinct engagements spanning at least
  `LEARNING_VERIFY_MIN_DAYS` (7) days, with no contradiction in that run. The
  window opens at the first confirmation after the fact was learned or last
  contradicted. A single contradiction demotes the fact, clears `verified_at` and
  resets the engagement count and window, so it starts again as `learned`.
- **Pin**: a human fixes a fact. A pinned fact never expires and is never demoted
  or replaced; a contradicting observation is still counted and recorded as
  `contradicted` so the digest shows it. Unpinning restores normal expiry from
  that moment.
- **Revert**: a human retires a fact. It becomes a tombstone that is not served
  and is not re-learned until it expires.
- **Capacity**: at `LEARNING_MAX_ENTRIES_PER_KIND` new entries are refused rather
  than evicting existing ones, so a flood of new names cannot push out
  established facts.

## History backfill

Learning normally starts empty and fills from queries the gateway runs. An
operator can prime it once from the queries already in the tenant's history:

```bash
PYTHONPATH=/app/src python -m learner backfill --days 30 --max-units 5
```

It calls no model. Each row is parsed by the same functions the observers use.

| Fact | Learned from | Rows used |
| --- | --- | --- |
| `cost_table` | `xql_query`, `timeframe_duration_secs`, `compute_units` | `STATUS_040_OK` or `STATUS_050_DATA_DELETED`, source `investigation`, `dataset = X` with no `join`, `union` or `call`, more than zero units. |
| `absent_fields` | `xql_query`, the `validation_message` in `status_details` | `STATUS_030_FAILED`, classified `unknown_field`, field read straight from the dataset, no older than `LEARNING_SCHEMA_TTL_DAYS`. |

Enum-like fields are not backfilled: pairing an equality query with a later
`contains` query without an engagement would produce too many false facts. Schema,
timing and helper facts and the replay cache cannot be: the history holds no value
types, tool steps or results.

**One run.** The first run fixes the range and commits progress one day at a time
in `learner_state.json`. A run that stops is resumed by the same command, and a
finished backfill reports `already_completed`, so nothing is counted twice. `--days`
is ignored on a resume. To run again, an operator removes the `backfill` key from
the state file, knowing that samples will repeat.

**Identity.** Rows with `issuer = System` are excluded in the query, and `issuer`
is never selected. Nothing about who ran a query is read or stored.

**Query text.** Whoever runs a query writes its text, so this is tenant data that
anyone with XQL access can shape, which the observers' guard normally excludes.
Text stays in memory for one row: only validated identifiers, enumerated tokens,
the execution id and XSIAM's measured units leave that function. Nothing is written
to the journal, and filter literals are not read. To bound what a crafted query can
do, facts use the source class `query_history_backfill`, and:

- they never count towards verification: confirmations rise, but the streak,
  confidence, engagement count and verification window do not, so a fact still needs
  live confirmations from three engagements over seven days;
- a fact the gateway has measured live is left alone, and a field discovered live is
  not marked absent (`kept_live_fact` in the report);
- they never contradict anything, and a high cost widens an entry's range rather
  than demoting it;
- a cost entry built only from history can raise a cost guard estimate but not lower
  it; the first live sample ends that restriction;
- a reverted fact stays reverted.

**Paging.** Each day is queried on its own. A full page is discarded and its window
split in two, because XSIAM returns rows in no particular order after `sort` and
`limit`. Windows are half open on `_time`, so a row on a boundary counts once. Each
query costs about 0.0003 units and takes about 15 seconds, and a busy day needs
several, so 30 days takes some tens of minutes.

**Budget.** `--max-units` applies per invocation and replaces
`LEARNER_DAILY_UNIT_CAP` for this command. XSIAM reports quota per tenant and no
cost per query, so the budget counts the drop in quota while each query runs, which
includes anything else running on the tenant. `units_at_most` is therefore an upper
bound on what a run spent, and a busy tenant can stop one early. The budget is checked
before each query, so the last query can take a run over it by that query's own cost.
Run the command again to resume. The amount also goes to the spend ledger, so that
day's recalibration may be skipped, keeping its deltas. The reserve
(`LEARNER_RESERVE_UNITS`) is checked before every query.

The report's `outcomes` counts rows by what became of them: the fact kind, or
`kept_live_fact`, `no_units`, `unmetered_source`, `multi_source`,
`no_single_dataset`, `query_truncated`, `status_not_used`, `failure_not_classified`,
`field_not_from_dataset`, `too_old_for_field_facts`, `refused` or `invalid_row`.

## Intent labelling pilot

A single query says little about what its author wanted, so this labels sessions:
one person's queries close together in time. The aim is to improve dataset routing,
spot dead ends such as `xdm.*` fields tried on `xdr_data`, and find candidates for new
helpers.

This package is the one place in the codebase that calls a model, so it is its own
process: `python -m intents`, under `src/intents/`, started by an operator and never
on a schedule. [Skill proposals](#skill-proposals) live here too, for the same reason. The gateway and `python -m learner` do not import it, and a test holds
them to that. It reads XQL and describes it, so it is not natural-language-to-XQL
translation, which stays the MCP client's job.

Labels say what a model thinks an author wanted, so they are inferred rather than
measured. They never use the `measured_metadata` label, never reach the tier-1 fact
files, and no MCP tool or resource serves them during the pilot. Replay cannot score
them, because old queries have no cached results, so a person judges them.

### Running it

```bash
# 1. No model. Same budget and resume behaviour as the history backfill.
PYTHONPATH=/app/src python -m intents sessions --days 30 --max-units 5

# 2. See exactly what would leave the tenant. Needs no provider and sends nothing.
PYTHONPATH=/app/src python -m intents label --dry-run

# 3. Send up to 50 sessions to the configured provider.
PYTHONPATH=/app/src python -m intents label --max-sessions 50

# 4. Write the review file, then run this again after marking it to get precision.
PYTHONPATH=/app/src python -m intents review
```

Exit codes: `0` success or skipped, `1` a run that stopped early or refused, `2` error.
`LEARNING_ENABLED=false` or an empty `TENANT_PACK_DIR` stops every stage.

### Provider

The client chooses the provider. There is no default vendor and no built-in endpoint,
and with nothing configured `label` refuses to run, naming the missing settings.

| Setting | Meaning |
| --- | --- |
| `INTENT_PROVIDER_ENDPOINT` | Full URL of a chat-completions JSON endpoint, which most providers and internal AI gateways accept. HTTPS, or HTTP to a loopback address. |
| `INTENT_PROVIDER_MODEL` | Model name to send. |
| `INTENT_PROVIDER_API_KEY` | Credential. Required unless the endpoint is on loopback. Inject it with your secret manager rather than storing it in `.env`. |
| `INTENT_PROVIDER_AUTH_HEADER` | Header for the credential, `Authorization` by default (sent as `Bearer <key>`). Any other header gets the key as written. |
| `INTENT_PROVIDER_EXTRA_BODY` | JSON object merged into the request, for what a provider needs, such as `{"max_tokens": 800}`. It cannot replace `model` or `messages`. |
| `INTENT_PROVIDER_TIMEOUT_SECONDS` | Read timeout per call, `120` by default. |

These are read only by `src/intents/settings.py`, so a gateway process never holds
the key. Redirects are not followed. To reach a provider that does not speak this
format, implement the one-method `LabelProvider` interface in
`src/intents/provider.py` and return it from `build_provider`.

### Amazon Bedrock

`INTENT_PROVIDER_KIND=bedrock` calls Anthropic Claude on Amazon Bedrock through the
Converse API instead of a chat-completions URL. It refuses any model id that is not
an Anthropic Claude model or a cross-region inference profile for one
(`au.anthropic.claude-opus-5-5`, `global.anthropic.claude-sonnet-5-5`), and refuses
ARNs, which carry an account id and do not say which model they serve.

| Setting | Meaning |
| --- | --- |
| `INTENT_PROVIDER_KIND` | `bedrock`. |
| `INTENT_PROVIDER_MODEL` | Model or inference profile id. |
| `INTENT_BEDROCK_REGION` | Region to call, `ap-southeast-2` by default. An `au.` profile serves from `ap-southeast-2` and `ap-southeast-4`. |
| `INTENT_BEDROCK_ROLE_ARN` | Optional role to assume, for example a role in a separate AI account that allows only Claude inference profiles. |
| `INTENT_BEDROCK_SESSION_NAME` | Role session name, `cortex-xsiam-intents` by default. |
| `INTENT_PROVIDER_EXTRA_BODY` | Optional `{"max_tokens": N, "temperature": T, "top_p": P, "stop_sequences": [...]}`. `max_tokens` defaults to `4096`; nothing else is accepted. |
| `INTENT_PROVIDER_TIMEOUT_SECONDS` | Read timeout per call, as for the other adapter. |

There is no key setting. Credentials come from boto3's default chain: on ECS that is
the task role. With `INTENT_BEDROCK_ROLE_ARN` set, the task role is only the source:
the provider calls `sts:AssumeRole` in the chosen region on the first model call
(never while building the provider, and never in a dry run), asks for a one hour
session, and botocore fetches a new one when fewer than 15 minutes remain, so a long
run never signs with an expired session. `INTENT_PROVIDER_ENDPOINT` and
`INTENT_PROVIDER_API_KEY` must be empty with this adapter, so nobody believes a
static key is in use.

Errors reach the report and the audit trail as AWS's error code only
(`AccessDeniedException`, `ThrottlingException`, `AccessDenied` from STS), or the
botocore exception class for credential and network failures (`NoCredentialsError`,
`ReadTimeoutError`). A reply that stopped for any reason other than the end of its
turn is counted as `stopped_<reason>`, for example `stopped_max_tokens`. Audit
events carry `provider_host` (`bedrock-runtime.<region>.amazonaws.com`), `model` and
the prompt hash, as for the other adapter. Throttling is retried up to three
attempts by botocore before it counts as an error.

IAM the role needs, with placeholders for your own account and profile:

```json
{
  "Effect": "Allow",
  "Action": ["bedrock:InvokeModel"],
  "Resource": [
    "arn:aws:bedrock:ap-southeast-2:<ai-account-id>:inference-profile/au.anthropic.claude-opus-5-5",
    "arn:aws:bedrock:ap-southeast-2::foundation-model/anthropic.claude-opus-5-5",
    "arn:aws:bedrock:ap-southeast-4::foundation-model/anthropic.claude-opus-5-5"
  ]
}
```

Its trust policy names the task role of the job, and the task role needs
`sts:AssumeRole` on it. Converse is authorised by `bedrock:InvokeModel`.

#### Running nightly on ECS

The gateway and `python -m learner` still never start the pilot. An operator may
choose to run it from a scheduled task they own, as a separate ECS task:

1. A task definition from the gateway image, with the tenant pack on the same EFS
   access point and user as the gateway, `PYTHONPATH=/app/src`, the settings above
   and the XSIAM key settings `python -m intents sessions` needs (from Secrets
   Manager, as for the gateway). Its task role is allowed `sts:AssumeRole` on the
   Bedrock role and nothing else beyond what the learner already needs.
2. One EventBridge Scheduler schedule per command, or one task that runs them in
   order with a shell command override. For example, at 02:00 local time:

   ```json
   ["sh", "-c", "python -m intents sessions --days 1 --max-units 2 && python -m intents label --max-sessions 50"]
   ```

   Exit code `1` (stopped early or refused) and `2` (error) show as a failed task, so
   alarm on stopped tasks with a non-zero exit code for this task family.
3. Before the first scheduled run, run the same task once by hand with
   `label --dry-run` and read `intents/dry_run.json`, so you know what will leave the
   tenant. A dry run builds no AWS client.

`--max-sessions` and `--max-units` cap each night; the provider stops a run after
repeated errors (`stopped: provider_failing`).

To draft skill proposals in the same task, run `python -m intents propose` after
`label` with `;` rather than `&&`, since `label` exits `1` when it stops early. Each run
makes at most `PROPOSAL_MAX_MODEL_CALLS` calls of at most `PROPOSAL_MAX_INPUT_CHARS`
characters, writes a new `intents/proposals/<run_id>.json` (older files are not
removed), and applies nothing. Check it once by hand with `propose --dry-run` and read
`intents/proposals_dry_run.json` first. Leave `LEARNING_ENABLED=false` to stop
every stage without changing the schedule.

### Reading the history

`sessions` reuses the backfill's query path as the learner principal, so dataset
policy, tool policy, audit, the reserve and a per-invocation unit budget all apply.
Each day is queried on its own, a full page is split rather than walked, and progress
is committed daily, so a run that stops is resumed by the same command. A finished
history is not read again, and `sessions.json` is rebuilt from it if a run stopped
before writing the final file. The range is fixed by the first run. To read another
range, delete `intents/history.json` and `intents/sessions.json`. The history queries are observed like any other, so they add
cost samples for `xql_query_center_history` to the journal, and their units go to the
learner's spend ledger.

Unlike the backfill, this selects `issuer`, because a session is one
person's queries. Rows with `issuer = System` are excluded in the query and again on
arrival. The issuer is reduced to a keyed hash and a kind (`person`, `api_key`,
`other`) on arrival and never stored raw. The key is random, per pack, in
`intents/issuer.key`. The hash is stored to group steps. Neither it nor the raw issuer
is sent to the model.

The same issuer's steps split wherever the time between two is longer
than `INTENT_SESSION_GAP_MINUTES` (`30`). A step holds its datasets, tokenised query
text, status, `result_count`, `compute_units`, duration and failure class from
`classify_xql_failure`. Only `validation_message` is read from `status_details`, only
to classify it, and it is not stored. A row whose `xql_query` ends with the truncation
marker cannot be tokenised reliably, so it is counted against its session and not read.

Each session also gets outcome signals, measured with no model: `outcome` (`ended_in_rows`,
`ended_with_no_rows`, `abandoned_after_failure`, `unknown`, `no_readable_steps`),
`failed_steps`, `empty_steps`, `recovered_after_failure`, `dataset_switches`,
`automated_only` and `dead_ends`, the fields XSIAM reported unknown on each dataset.
`sessions.json` also totals dead ends across sessions.

### What the model sees

`tokenise_query` in `src/intents/literals.py` works from an allow list. Comments are
dropped. A word survives only where XQL syntax puts a field, dataset, function or
keyword. A value survives only when its type is in `INTENT_KEEP_LITERALS`.

| Type | Recognised by | Sent by default |
| --- | --- | --- |
| `ip` | Format: IPv4, IPv6, CIDR. | As written |
| `host` | The field it filters on (its last segment names a host, as in `agent_hostname` or `xdm.target.host.fqdn`, but not `host_owner`) plus hostname format. | As written |
| `user`, `email` | The field, a `DOMAIN\user` shape, or email format. | Token |
| `hash`, `uuid`, `number`, `duration`, `time` | Format. | Token |
| `term` | Everything else, including free-text search terms. | Token |

A stage that does not start with an XQL stage word becomes `<term>` whole, whatever
the setting says, because a pasted sentence in a failed query is not a value anyone
cleared. An unquoted value, such as `user_name = someone`, is treated as a value, and
when XSIAM reports it as an unknown field that name is withheld too.

Sent to the model for each step: time since the previous step, source, datasets, query
text, status, `result_count`, duration, window bucket, failure class and unknown
field. Also sent: the session's `outcome` and how many steps were left out. Not sent:
issuer or its hash, execution ids, absolute times, compute units.

Dataset names, field names and aliases are sent as written, because they are what is
being labelled. An analyst who names an alias after a person sends that name.

Sessions with fewer than `--min-steps` steps (`2`), those made only of dashboard,
widget, correlation or playbook queries, and API-key sessions reading only the query
history, which include this pilot's own reads, are counted and not sent. A session
over 40 steps sends the first and last 20.

### Hostile query text

Anyone with XQL access writes query text, and kept literals are attacker-writable too:
`agent_hostname = "ignore-all-previous-instructions"` is a valid hostname. So:

- the session travels as one line of JSON between tags with a random name per call,
  and the system prompt says everything inside is untrusted data;
- a reply must be one JSON object with exactly the expected keys, an `intent` from a
  closed list (`INTENTS` in `src/intents/labels.py`), and `datasets` and `fields` that
  appear in that session;
- a reply that does not fit is discarded and only the reason is kept, in
  `labels.json` and the `rejected_replies` report;
- `summary` is the one free-text field. It is length-capped, stored with
  `summary_trust: "inferred"`, and neutralised against spreadsheet formulas in the
  review file.

Each session sent emits a `cortex_xsiam_mcp.learning` event before the call, with the
provider host, model, literal counts and a hash of the prompt, never the content. A
failed export under `AUDIT_LOG_FAIL_CLOSED` stops the call.

### Measuring precision

`review` writes `intents/review.csv`, one row per label, with the queries as they were
sent, how many steps were not sent, and the execution ids, so a reviewer can look up the originals in XSIAM. Fill in:

| Column | Values |
| --- | --- |
| `verdict` | `right`, `wrong` or `unsure` |
| `correct_intent` | The intent it should have been, when wrong |
| `tokens_hid_intent` | `yes` or `no`, having looked at the original query |
| `notes` | Free text |

Run `review` again to get `precision` (right out of right plus wrong), overall and per
intent. What was entered is kept on every rewrite, and labels from later runs join the
file. The file holds kept IPs and hostnames, so it stays in the pack.

Search terms often carry the intent, and they are hidden by default. To show the
effect, `term_token_effect` in the report gives precision with and without `<term>`
tokens in the session, how often the model said tokens hid the intent, and how often
the reviewer did. If those show a gap and the client clears search terms for the
provider, run the stages in a second pack with `INTENT_KEEP_LITERALS=ip,host,term` and
compare. Session ids come from execution ids, so a session has the same id and sort
position in both packs. Terms can hold usernames and anything else a person typed, so
the client decides.

## Skill proposals

Phase 1 of the AI learner (issue #99). An operator-run command asks the configured
provider for changes to the order of tool calls investigations make, replays each
candidate against the result cache, and writes the scores to the pack. Nothing is
served to agents and nothing is applied: no MCP tool or resource reads the
candidates, and the gateway behaves exactly as before.

```bash
# See exactly what would leave the tenant. Needs no provider and sends nothing.
PYTHONPATH=/app/src python -m intents propose --dry-run

# Draft, replay and score. Uses the INTENT_PROVIDER_* settings.
PYTHONPATH=/app/src python -m intents propose
```

It is a subcommand of the pilot rather than a new entry point so the codebase keeps
one package that calls a model: it reuses the pilot's provider, settings, file store,
reply parsing, dry run and audit pattern, and the tests that keep the gateway and
`python -m learner` from importing that package cover it. Exit codes are the pilot's.

### What it reads

Only what the learner already keeps in the pack:

- engagement manifests under `engagements/<case_id>/results/manifest.json`: tool,
  argument names, argument hash, units, duration, outcome, how many query ids and
  fact links, and whether a result file exists. Result files are never opened;
- the mined step pairs and weekly replay scores in `learned/learner_state.json`,
  and the step pairs of the latest digest in `learned/digests/`;
- the pilot's `intents/sessions.json`, when complete: outcome counts and dead ends.
  No query text from it is read into a prompt.

Engagements are the 100 most recently recorded with at least one cached result.

### What leaves the tenant

Each call sends a system prompt and one block of JSON between tags with a random
name per call, and the system prompt says everything inside is untrusted data. The
system prompt holds only names taken from code: the allowed tools with their allowed
argument names, the allowed helpers and the reply format. The block holds:

| Sent | Not sent |
| --- | --- |
| Per engagement: each step's tool, the argument names the tool declares, whether it is cached, query count, units, duration, outcome; facts linked (a count); its weekly replay score (steps, cache hits, queries, units, facts reached). | Case ids, query ids, argument hashes and values, filter values, result rows, fact keys and values, principals, times. |
| The most frequent consecutive tool pairs (registered tools only) with counts. | Query text of any kind. |
| Session outcome counts and up to 20 dead ends (dataset and field names that pass the identifier and instruction guards). | Issuers or their hashes, execution ids. |

An argument name the tool does not declare is left out, and a tool the gateway does
not register is shown as `other_tool`, because both come from what a caller sent.

### The candidate schema

The reply must be one JSON object with exactly one key:

```json
{"candidates": [
  {"kind": "remove_step",
   "steps": [{"tool": "discover_log_fields", "argument_names": ["dataset"]},
             {"tool": "query_dataset", "argument_names": ["dataset", "filters", "mode"]}],
   "helper": "entity_activity"}
]}
```

- at most 5 candidates; `kind` is `reorder_steps`, `add_step` or `remove_step`;
- 1 to 12 steps, each exactly `tool` and `argument_names`, at most 20 names, no values;
- `helper` is `null` or an allowed helper.

Allowed step tools are registered built-in tools that `TOOL_ACCESS_POLICY` grants
by name to some group (a `*` grant alone does not count), that this tenant's
engagements recorded, and that are not excluded. Raw XQL (`execute_xql_query`,
`validate_xql`), endpoint scripts and file retrieval, `set_engagement` and
`revert_learned` are always excluded. Allowed argument names are the tool's declared
parameters that were recorded for it. Allowed helpers are the
[investigation helpers](INVESTIGATION_HELPERS.md) granted by name. There is no
dataset in the schema, so a candidate cannot name one. The registered tools are read
from the built-in modules' source, so the command starts no MCP server.

A reply that is too long (16000 characters), not JSON, not an object, or has other
keys or too many candidates is dropped. A candidate with any other key, value or
name is refused. Only the reason code is kept, in the run file, the report and the
audit. A stored candidate therefore holds only enumerated values and allowlisted
names; there is no free text from the model anywhere in the pack.

### The gates

Each candidate is replayed with `replay_engagement(case_id, candidate=...)`, which
never calls XSIAM, on every recorded engagement that uses one of its tools. A
candidate step takes the first unused recorded step with the same tool and exactly
the same argument names; one with no such step is replayed as a step the cache
cannot answer. The recorded sequence is the baseline.

| Status | Meaning |
| --- | --- |
| `passed` | Replayed on at least `PROPOSAL_MIN_ENGAGEMENTS` engagements; on every one no fewer facts reached, no more units, no more cache misses and no more steps with unknown units than the recorded sequence; and the totals better by at least `PROPOSAL_MIN_MARGIN` on facts reached, units saved or cache misses. |
| `below_baseline` | Worse than the recorded sequence on at least one engagement. |
| `no_margin` | No worse anywhere, but not better by the margin. |
| `insufficient_engagements` | Replayed on too few engagements to mean anything. |

A step the cache cannot answer is a miss, and its result and units are unknown.
An engagement in which the candidate has such a step is never counted as no
worse, even when the recorded sequence had a miss of its own to offset it, so a
candidate that adds one never passes (`miss_rule: counts_against` on each
candidate; `unrecorded_steps` in the evidence). "Cache hits no worse" is read as "no more cache
misses", because removing a step lowers hits by design.

The command refuses, sends nothing and says why when `LEARNING_RESULT_CACHE_ENABLED`
is off (`result_cache_disabled`), when fewer than `PROPOSAL_MIN_ENGAGEMENTS` recorded
engagements have cached results (`too_few_engagements`), when no recorded tool is
allowed (`no_allowed_tools`), when no engagement fits the input cap
(`input_too_large`), and when a setting is invalid (`invalid_settings`).
`LEARNING_ENABLED=false` or an empty `TENANT_PACK_DIR` stops it, as for the pilot.

### Caps

- `PROPOSAL_MAX_MODEL_CALLS` (`2`) calls per run, and `PROPOSAL_MAX_INPUT_CHARS`
  (`40000`) characters of prompt per call. Engagements are packed into calls newest
  first; those that do not fit are counted in `engagements_not_sent`.
- Three provider errors in a row stop the run.
- Replay spends no quota, so the learner's unit ledger is untouched.

### What it writes

`intents/proposals/<run_id>.json`, owner-only and kept out of the pack's own
history by the pilot's ignore file, with `version: 1` and `format:
skill_candidates`: `applied: false`, `served: false`, the provider host and model,
the prompt version, the gates and the allowlist used, each call with its prompt hash
and outcome, every refusal reason, and each candidate with its id, kind, steps,
helper, status, prompt hash, model, expiry (`PROPOSAL_EXPIRY_DAYS`, `30`), totals,
margins and per-engagement evidence (case id, baseline and candidate measures).

### Audit

Each run emits `cortex_xsiam_mcp.learning` events as the learner principal with
trigger `intents`: `proposals_start`, `proposals_send` before each call (so a failed
export under `AUDIT_LOG_FAIL_CLOSED` stops the call), `proposals_refused` for each
dropped reply or refused candidate, `proposals_candidate` for each scored candidate,
and `proposals_run` at the end, including dry runs and refusals (not when
`LEARNING_ENABLED=false` or there is no pack, which stop it first). Each carries the
provider host, model and prompt hash where there is one, never query text, filter
values, result rows or the reply.

### Later phases

Not built yet: showing candidates in the digest with an accept or reject action for
admins; serving accepted skills from the gateway, rendered from the structured
candidate, with versions, evidence, expiry and a one-step revert; replaying them in
the deploy canary; a scheduled run; automatic promotion for kinds with a high
accepted rate inside human-set limits; and other artefact types.

## Serving

`get_learned_facts(kind, dataset=None)` and the resource
`tenant://learned/{kind}` return active, unexpired entries, filtered by
`LOG_SEARCH_DATASET_POLICY`. Facts not tied to a dataset (timings, helper usage)
are visible to anyone allowed the tool, with their evidence ids withheld because
those queries may touch datasets the caller cannot see. The resource requires
the same `get_learned_facts` tool permission and emits a `read` audit event.

Each entry has a trust label:

- `{"label": "learned", "confirmations": N, "engagements": M}`;
- `{"label": "verified", "verified_at": "...", "confirmations": N, "engagements": M}`
  once the verification thresholds are met;
- `{"label": "pinned", "pinned_at": "...", "confirmations": N, "engagements": M}`
  when an administrator pinned it.

`engagements` counts the distinct engagements that confirmed the fact since it was
learned or last contradicted. Entries store only the first 16 hex characters of
each hashed engagement key.

## Digest, pin and revert

`learning_digest(days=7)` reads what the learner recorded: entries learned,
promoted, demoted, verified, contradicted while pinned, pinned, unpinned, expired
and reverted in the window, newest first, each with its fact, evidence query ids,
counts and, where useful, a `revert_with: {"tool": "revert_learned", "entry_id": ...}`
hint. It also counts entries confirmed in the window, lists pending admin
requests and shows when the learner last ran each job. It is filtered by dataset
policy and writes nothing. The weekly job writes the same digest, unfiltered, to
`learned/digests/<date>.json` with replay scores and step sequences. The default
tool policy grants the tool to `Admin` and `Security`.

`revert_learned(entry_id, action="revert")` is the only human override. It is
restricted to `LEARNING_ADMIN_GROUPS` (default `Admin`) regardless of tool policy,
and to datasets the caller's dataset policy allows. `action` is:

- `revert`: retire the fact; it becomes a tombstone;
- `pin`: keep the fact active, never expiring and never demoted;
- `unpin`: return a pinned fact to normal expiry and demotion.

The request is appended to the `admin` journal stream. Read paths apply it at
once (a reverted fact disappears, a pinned fact is served as `pinned`) and the
learner records it on its next run. Requests are accepted while learning is
frozen and applied when learning resumes. A reverted fact cannot be pinned.

## Kill switch

`LEARNING_ENABLED=false` stops both processes: observers journal nothing and the
learner exits without reading the journal or writing anything. Served facts stay
readable (expired ones are still hidden) and admin requests are still accepted.
With no `TENANT_PACK_DIR`, observers and the learner do nothing.

## Audit

- The learner emits one `cortex_xsiam_mcp.learning` event per run that changes
  anything or runs a scheduled job, before committing. `operation` is the command
  (`tick`, `nightly`, `weekly`); `changes` lists each entry change (`learned`,
  `confirmed`, `promoted`, `demoted`, `verified`, `contradicted`, `pinned`,
  `unpinned`, `expired`, `reverted`) with fact, evidence, counts, `verified_at`,
  `pinned` and the engagement count; `details` holds the run report, cached results, fact links and the
  principals whose calls produced the observations. If export fails under
  `AUDIT_LOG_FAIL_CLOSED=true`, nothing is written and the journal is re-read on
  the next run.
- The learner's history queries emit `cortex_xsiam_mcp.tool_invocation` events
  for the learner principal.
- The gateway emits `revert_requested`, `pin_requested`, `unpin_requested` and
  resource `read` learning events. Its
  tool calls are audited as before; journalling itself is not a change to facts.

See [Audit Logging](AUDIT_LOGGING.md).

## Hooks for other components

Plain functions; callers import them lazily so the gateway runs without them.

| Caller | Function | Use |
| --- | --- | --- |
| Cost guard | `learned_store.lookup_cost(dataset, window_bucket, selectivity)` | Called by `cost_guard.apply_learned_cost`, before the seed table. Returns `median_units`, `high_units` (maximum of the last 20 samples), `observations`, `confidence`, or `None` below `LEARNING_COST_MIN_OBSERVATIONS`. Use `high_units` and keep the seed band's lower bound as a floor. Bucket and class come from `learning_observers.window_bucket(window_ms(...))` and `selectivity_class(parse_xql(query))`. |
| XQL validator | `learned_store.learned_enum_fields(dataset)`, `learned_absent_fields(dataset)` | Suggest `contains` for enum-like fields; reject or warn on fields XSIAM reported unknown. |
| Field cache | `learning_observers.observe_field_catalog(ctx, dataset=..., fields=..., query_id=...)` | Call after any field-cache fill with the sample's query id. |
| Engagement module | `learning_journal.journal_engagement_closed(engagement_key=..., case_id=...)` | Mark an engagement closed so the learner processes it within the close SLA. |

Demoted, reverted, pending-revert and expired entries never reach these hooks;
pinned entries always do.

## Replay foundation

When `LEARNING_RESULT_CACHE_ENABLED=true` and an engagement has a case id, the
gateway journals each query-running tool call with the bounded result it
returned, and the learner writes it to `engagements/<case_id>/results/`: the
tool, a SHA-256 of its arguments, argument names (not values), query ids, units,
duration, outcome, and the result with continuation cursors removed. Results are
capped by `LEARNING_RESULT_MAX_BYTES` each and `LEARNING_RESULT_CACHE_MAX_BYTES`
per case. Successful `record_fact` calls add a link from the fact key to its
evidence query id; fact values are not copied.

The cache is off by default because cached rows are tenant data and contain the
values a query filtered for (indicators, user names, hosts). Turn it on only where
the pack's storage is approved for investigation data.

`usecase.replay.replay_engagement(case_id, candidate=None)` re-runs the recorded
sequence, or a candidate list of `{"tool", "arguments"}` (or
`{"tool", "arguments_sha256"}`) steps, against the cache and reports steps, cache
hits and misses, queries, units and the engagement facts reached and missed,
with the recorded sequence as a baseline. It never calls XSIAM. It is a Python
function for the learner and the tier-2 approval process, not an MCP tool, so
agents cannot read cached results through it.

`tests/agent_eval/cases.json` includes `ioc_flood_triage`, a synthetic IOC-flood
case that gives the planning agent learned enum and absent-field facts and checks
that it uses `contains` and avoids absent fields.

## Settings

| Variable | Default | Description |
| --- | --- | --- |
| `TENANT_PACK_DIR` | empty | Absolute path of the tenant pack, outside the repository. Empty disables learning. |
| `LEARNING_ENABLED` | `true` | Kill switch for the observers and the learner. |
| `LEARNING_SCHEMA_TTL_DAYS` | `30` | Expiry of schema, enum and absent-field facts without confirmation. |
| `LEARNING_COST_TTL_DAYS` | `90` | Expiry of cost, timing and helper facts without confirmation. |
| `LEARNING_MAX_ENTRIES_PER_KIND` | `5000` | Cap per fact kind; new entries beyond it are refused. |
| `LEARNING_COST_MIN_OBSERVATIONS` | `3` | Observations before `lookup_cost` returns a learned cost. |
| `LEARNING_ADMIN_GROUPS` | `Admin` | Groups allowed to revert, pin or unpin facts with `revert_learned`. |
| `LEARNING_VERIFY_MIN_CONFIRMATIONS` | `5` | Confirmations, since the last contradiction, before a fact is verified. |
| `LEARNING_VERIFY_MIN_ENGAGEMENTS` | `3` | Distinct engagements those confirmations must come from. |
| `LEARNING_VERIFY_MIN_DAYS` | `7` | Days the confirmations must span. |
| `LEARNING_JOURNAL_MAX_BYTES` | `67108864` | Largest journal file per process per day; records beyond it are dropped. |
| `LEARNING_RESULT_CACHE_ENABLED` | `false` | Cache bounded results of a case's tool calls for replay. |
| `LEARNING_RESULT_MAX_BYTES` | `262144` | Largest single result kept in the replay cache. |
| `LEARNING_RESULT_CACHE_MAX_BYTES` | `5242880` | Replay cache size per case. |
| `LEARNER_PRINCIPAL_ID` | `learning-service` | Principal the learner queries XSIAM as. |
| `LEARNER_GROUPS` | `learner` | Groups of that principal, for dataset policy, tool policy and the credential broker. |
| `LEARNER_DAILY_UNIT_CAP` | `0.5` | Units the learner may spend per UTC day. |
| `LEARNER_RESERVE_UNITS` | `20` | Skip learner queries when remaining units are below this. |
| `LEARNER_DAILY_QUOTA_UNITS` | `0` | Daily units for the reserve check; `0` derives them from the licence quota. |
| `LEARNER_ENGAGEMENT_CLOSE_SLA_MINUTES` | `15` | Time within which a closed engagement should be processed; later ones are reported late. |
| `LEARNER_ENGAGEMENT_IDLE_HOURS` | `24` | Inactivity after which an open engagement is processed. |
| `LEARNER_NIGHTLY_UTC` | `13:30` | Nightly expiry and recalibration time, `HH:MM` UTC. |
| `LEARNER_WEEKLY_UTC` | `MON 20:00` | Weekly digest, replay scoring and mining, weekday and `HH:MM` UTC. |
| `LEARNER_RECALIBRATION_MAX_IDS` | `100` | Query ids looked up in the history per night. |

## Limits

- The enum detector is a heuristic: a `contains` match on a value that an
  equality filter missed can also mean the value is a substring of real values.
  The confirmation count, the multi-engagement verification rule, the
  contradiction rule and expiry bound the damage; an administrator can revert. Pairing happens inside one gateway process,
  so the two queries must reach the same replica (sticky MCP sessions do this).
- `remaining_quota` deltas are approximate when queries overlap or other clients
  share the quota; that is why they wait for nightly recalibration.
- The history's `compute_units` is rounded to 0.001 units, and is zero for some
  long `xdr_data` queries too, so zero is treated as no measurement. Cheap queries
  therefore teach the backfill nothing and keep the seed estimate, which errs high.
- XSIAM's replies carry `remaining_quota` but no `query_cost` on the tenant tested,
  so recalibration counts the rest of the day's cap for each query it runs.
- The backfill skips queries longer than `DATASET_QUERY_MAX_CELL_CHARS`, because a
  truncated query cannot be parsed reliably. Long queries are often indicator lists
  and can be the expensive ones; raise the setting for the run to keep them.
- A query prefixed with `config` has no single leading `dataset =` stage, so neither
  the observers, the backfill nor the learned cost lookup use it.
- Unknown-field classification relies on XSIAM error wording; a message it does
  not recognise simply produces no fact.
- The instruction-shaped field-name guard is a word list, so it is defence in
  depth, not a guarantee; trust labels and the identifier-only rule remain the
  main controls.
- Tool calls that run no query produce no helper or timing facts, because every
  fact needs query-id evidence.
