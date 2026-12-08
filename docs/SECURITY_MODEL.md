# Security Model

## Current State

The current implementation authenticates to XSIAM with either a configured
default API key or a role/group-scoped credential profile selected by the
credential broker.

For HTTP transport, incoming users can be authenticated through Entra bearer
JWT validation, HMAC-signed trusted gateway identity forwarding, or either path
when `MCP_IDENTITY_AUTH_MODE=entra_or_gateway`. `MCP_IDENTITY_AUTH_MODE=api_key`
replaces both with per-person static keys for a small test group: the gateway
holds only each key's SHA-256, maps it to a principal and groups set by the
operator, and applies the same tool, dataset and audit controls. A static key
is a bearer secret with no second factor, so it is a stopgap before Entra.

Every MCP tool invocation is checked against `TOOL_ACCESS_POLICY`.
`query_dataset`, `search_logs`, and discovery tools enforce dataset allowlists
using verified groups/app roles from `MCPContext`. `execute_xql_query` requires
both a privileged group and an all-datasets policy grant. Every MCP tool call is
audited through middleware, with optional export to a Cortex XSIAM HTTP Log
Collector.

In local stdio development, groups can come from environment defaults. In
production HTTP deployments, groups must come from verified identity claims.

Engagement modes (`set_engagement`) only narrow access: a mode can hide tools
that group policy grants but cannot grant a tool or dataset. Tools a principal
cannot invoke are not advertised. Engagement state is bound to the session and
to the principal, case files are principal-scoped and refused inside a git
working tree, and continuation cursors are bound to the mode and case. See
[Engagement Modes](ENGAGEMENT_MODES.md).

Every tool only reads from XSIAM except `run_endpoint_script`, which is off by
default and gated as described under
[Endpoint script execution](#endpoint-script-execution).

## Target State

The target security model supports two deployment modes:

- Direct mode: the MCP server validates Entra ID tokens from the MCP client.
- Gateway mode: an optional AI gateway such as Portkey or LiteLLM validates the
  user, routes the request, and forwards identity claims that the MCP server can
  verify.

Gateway mode is useful for organizations that already centralize AI traffic, but
it is not required for teams that can connect MCP clients directly to this
server.

```mermaid
sequenceDiagram
  actor User
  participant Client as MCP Client
  participant Entra as Entra ID
  participant AIGateway as Optional AI Gateway
  participant Gateway as MCP Gateway
  participant Policy as Policy Engine
  participant XSIAM as Cortex XSIAM

  User->>Client: Start investigation
  Client->>Entra: Authenticate
  Entra-->>Client: Token
  alt Direct MCP deployment
    Client->>Gateway: Tool call + Entra token
  else Optional AI gateway deployment
    Client->>AIGateway: Tool call + Entra token
    AIGateway->>Gateway: Tool call + verifiable identity claims
  end
  Gateway->>Gateway: Validate token or gateway claims
  Gateway->>Policy: Authorize tool and dataset
  Policy-->>Gateway: Allow/deny + credential profile
  Gateway->>XSIAM: API call with least-privilege key
  XSIAM-->>Gateway: Result
  Gateway-->>Client: Result
```

## Authorization Layers

| Layer | Purpose |
| --- | --- |
| Identity | Verify the human or service calling MCP. |
| Tool policy | Decide which tools can be invoked. |
| Dataset policy | Decide which XSIAM datasets can be queried. |
| Credential policy | Select a pre-provisioned least-privilege XSIAM API credential. |
| Output controls | Suppress unrequested fields, enforce row, field, cell, and byte budgets, and redact named fields per dataset and group (`OUTPUT_REDACTION_POLICY`). |
| Audit | Record every tool invocation and policy outcome. |

## Dataset Policy

Dataset policy is checked before dataset discovery, field sampling, typed query
compilation/execution, continuation, and compatibility `search_logs` calls.

Example:

```json
{
  "Security": ["*"],
  "Tier1": ["xdr_data"]
}
```

`Security` can query all datasets. `Tier1` can query only `xdr_data`.

Typed queries still require one explicit dataset even for principals with `*`.
Raw XQL is not parsed for authorization; instead it is limited to principals
that already have both raw-XQL privilege and `*` dataset access. Every raw
query must end with a numeric limit stage, which is clamped before submission
so synchronous and polled result paths share the same row bound.

## Query And Result Controls

`query_dataset` compiles allowlisted operators and aggregate functions rather
than accepting an XQL string. It enforces:

- explicit row projections;
- server caps for filters, metrics, grouping, fields, rows, cell length,
  response bytes, and timeframe;
- a process-level semaphore hard-capped at four concurrent XQL queries;
- timeout-bounded polling, capped at `XQL_TIMEOUT_CEILING_SECONDS`;
- the XQL cost guard, which applies to raw and typed queries alike: a required
  timeframe, an estimate per query, refusal above the approval threshold
  without approval, and refusal of any query that would take the shared quota
  below the automation reserve, which approval cannot override;
- removal of any columns XSIAM returns outside the requested projection;
- metadata-only upstream HTTP and XQL failure errors so XSIAM response bodies
  and query error details cannot echo queries, filters, or tenant data into MCP
  responses or logs;
- untrusted-data provenance on returned rows.

Enum fields are filtered with `value_type: enum`; the member name must be a bare
uppercase identifier and is emitted as `ENUM.<NAME>`, never as caller-supplied
XQL.

`execute_xql_query` requires a terminal numeric `| limit N`, which the server
clamps. Comments (`//` and `/* */` outside string literals) are removed before
that check and before submission. XSIAM ignores comments, so a check on the raw
text could be satisfied by a limit the engine never runs.

Question-shaped helpers (`resolve_entity`, `firewall_traffic`,
`firewall_verdict`, `entity_activity`, `dataset_health`,
`threat_intel_lookup`, `coverage_gap`) choose datasets
server-side. They use the same compiler, executor, dataset policy, and output
budgets, add a per-call query budget, and report every dataset and query hash
in the audit event. See [Investigation Helpers](INVESTIGATION_HELPERS.md).

Continuation uses an encrypted keyset cursor instead of an offset. The cursor
contains no plaintext plan, is time-limited, and is bound to principal, tenant,
auth source, groups, and a hash of the dataset policy and any output
redaction policy. Dataset authorization is checked
again on every continuation call.

## Output Redaction

`OUTPUT_REDACTION_POLICY` lets an operator name fields, per dataset, whose
values a group must not see through the gateway. It is off unless configured
([Configuration](CONFIGURATION.md#output-redaction)).

Blanking a column on the way out is not enough: an agent that cannot see a
value can still learn it by filtering on it, sorting by it, grouping on it,
measuring it, or renaming it in raw XQL. So for a principal subject to a rule:

- typed plans may project a redacted field, which comes back as
  `"[REDACTED]"`, but may not filter, sort, group, measure, bin or seek on it.
  The value is replaced before the response budget is applied, so its length
  does not show in the byte count or in which rows fit;
- raw XQL and the `validate_xql` probe are refused on any dataset with a rule
  for the caller, and on any query whose datasets cannot all be named;
- server-built joins (`coverage_gap`) and the case, issue and alert API tools
  are refused, because their output cannot be traced to one field. That
  includes the response actions that read a case or alert to preview a change
  (`update_case`, `update_alert`, and `block_hash` or `allow_hash` with a
  `case_id`);
- every tool is classified for redaction, and a tool that is not, such as an
  operator's custom or remote component tool, is refused for a principal
  subject to any rule;
- raw-record fields (`_raw_log` and similar) are redacted on any dataset with a
  rule for the caller;
- continuation cursors bind the redaction policy, and a continued plan is
  checked again.

What it does not protect against:

- exempt groups see everything their dataset policy allows, and a member of an
  exempt group is exempt from that rule whatever other groups they hold;
- anyone with XSIAM console access, a direct XSIAM API key, or the gateway's
  own XSIAM credentials reads the data without passing through the gateway;
- field names and the number of matching rows remain visible; only values are
  redacted;
- a field that is not named in a rule but carries a redacted value in its text
  (a message, a description, a JSON blob other than the raw-record fields) is
  not redacted. Name such fields too, or deny the dataset;
- the gateway knows no XDM or other alias for a field beyond letter case,
  dotted sub-fields and the string-cast fields, which keep their name. A
  dataset that exposes the same value under another name needs that name in
  the rule;
- values an exempt principal records with `record_fact` stay in that
  principal's own engagement log, which other principals cannot read;
- endpoint script output, retrieved files, and the OpenAPI asset and
  vulnerability tools are not dataset rows and are not covered; control them
  with `TOOL_ACCESS_POLICY`;
- the endpoint response actions (`isolate_endpoint`, `unisolate_endpoint`,
  `quarantine_file`, `restore_file`, `scan_endpoint`) show endpoint names and
  users from the endpoint API in their previews, as `get_filtered_endpoints`
  does; control them with `TOOL_ACCESS_POLICY` and each feature's groups;
- the engagement result cache under the tenant pack stores an exempt caller's
  unredacted results keyed by case, not by principal. It is not served to
  agents today; any future use that serves it must key on the caller's
  applicable rules;
- the intent pilot keeps literal values of the types its settings list in the
  query text it sends to the configured model, whatever the redaction policy
  says.

## Audit Logging

Tool invocation audit is implemented. It records principal, groups, tool,
outcome, dataset, argument hashes, duration, and the selected nonsecret XSIAM
credential profile. Cortex XSIAM SIEM export is supported through an HTTP Log
Collector.

Raw XQL is hashed by default. Full query logging requires
`AUDIT_LOG_INCLUDE_QUERY_TEXT=true`.

## Learned Facts

Tier-1 learning writes measured tenant facts to `<TENANT_PACK_DIR>/learned/`
(see [Learning](LEARNING.md)). Controls:

- gateway observers only append validated records to a per-process journal, off
  the event loop and after the result is returned; they never write fact files,
  never block a call and never raise into one;
- the learner process is the single writer of fact files, under a lock, and
  validates every journal record again; journal files that are symbolic links or
  writable by group or others are ignored;
- facts derive only from query metadata, row counts, classified error classes,
  field names, value types and timings; result cell values are never read, and
  filter literals are held only as in-memory hashes;
- evidence must be query ids XSIAM returned to the journalling process; free
  text, unknown keys, over-long values and instruction-shaped field names are
  refused on write and ignored on read;
- an `unknown_field` classification names only a field already present in the
  submitted query outside string literals;
- served facts are filtered by dataset policy, carry a trust label and
  `content_trust: "measured_metadata"`; facts spanning datasets withhold their
  evidence ids; the resource requires the `get_learned_facts` tool permission;
- verification is automatic and needs repeated confirmation across several
  engagements over at least a week with no contradiction, so one session cannot
  verify a fact; one contradiction removes verification;
- the intent labelling pilot is a separate operator-run process, so the gateway and
  the learner call no model. It sends only IP addresses and hostnames as written,
  validates replies against a closed schema, and keeps results, marked inferred, in
  the tenant pack, unserved;
- every learner run is audited before commit; `LEARNING_ENABLED=false` stops the
  observers and the learner; revert, pin and unpin are restricted to
  `LEARNING_ADMIN_GROUPS`;
- the learner queries XSIAM only as its own `learner` principal under the normal
  dataset and tool policy, within a daily unit cap, and not below the reserve;
- the history backfill, which an operator starts once, is the one path that reads
  query text from XSIAM rows. That text is author-controlled, so it stays in memory
  and only validated identifiers and tokens leave it; its facts never count towards
  verification, never contradict or replace a live fact, and can raise a cost
  estimate but not lower it. It never selects `issuer`;
- the replay cache is off by default, holds only results the gateway already
  returned, is capped, owner-only and git-ignored in the pack, and is not exposed
  as an MCP tool.

## Endpoint script execution

Off by default (`SCRIPT_RUN_ENABLED=false`). This is the gateway's only tool
that changes state outside the gateway: it runs a script on endpoints.

What it can do:

- list the allow-listed scripts in the tenant's agent script library;
- run one of them on named endpoints, with bounded parameters;
- list the runs the caller started, and read the status and capped results of
  one of them;
- save a run's retrieved files to a private directory on the gateway host.

Guard rails, all enforced in `src/usecase/script_run.py` before anything is
sent to XSIAM, and repeated in the tool policy middleware where they decide
listing:

| Rule | Control |
| --- | --- |
| Off by default | With the switch off the tools are not registered, not listed, and refused on call. |
| Explicit grant | `run_endpoint_script` and `get_endpoint_script_run` need a group in `SCRIPT_RUN_GROUPS` as well as the `TOOL_ACCESS_POLICY` grant. `*` is not enough and there is no wildcard group. |
| Script allow-list | Only uids in `SCRIPT_RUN_ALLOWED_SCRIPTS` run. An empty list runs nothing. The uid is checked before any API call. |
| Version pin | Optional. When a uid is pinned to a `modification_date` and XSIAM reports another, the run is refused with `script_changed`. |
| High-risk scripts | The script is read from XSIAM before every run. It is refused unless XSIAM reports `is_high_risk: false`; a failed or incomplete lookup refuses. |
| Endpoint cap | An explicit, de-duplicated list of ids matching a strict pattern, within `SCRIPT_RUN_MAX_ENDPOINTS` (hard ceiling 200). No wildcard, no "all endpoints", and the only filter sent is the id list. |
| Endpoint resolution | Every id is looked up in XSIAM before approval. An unknown id (`endpoint_unknown`) or a failed lookup (`endpoint_lookup_failed`) refuses the run. |
| Engagement mode | Only `incident_response` and `threat_hunt`. The lock is fixed in code, so `ENGAGEMENT_MODE_POLICY` cannot expose the tools in `operations` or `unset`; it can still hide them. |
| Human approval | Every run. Elicitation asks the analyst and shows the script and uid, every endpoint by name, id, and status, every parameter value in full, the timeout, and the reason. Nothing is shortened. Control, direction-override, and other hidden characters are written as visible escapes, so two different values never look the same. A declined, cancelled, timed-out or failed prompt refuses the run; when the client supports elicitation only an accepted prompt approves and the typed argument is ignored. Without elicitation the analyst's typed `approval` argument is required and stored only as a SHA-256. |
| Approval binding | A typed approval is accepted only for the exact request this process already refused with `approval_required` for the same principal, once, within 15 minutes. The request is the script uid and the `modification_date` XSIAM reported, the endpoint ids, the parameters, the timeout, and the reason; changing any of them needs a new approval. A first call that carries an approval is refused, so the details are always returned before an approval is used. |
| Check before sending | After the approval and immediately before the send, the script is read again. A changed `modification_date`, a high-risk flag, a pin that no longer matches, or a failed lookup refuses the run; nothing is sent and nothing is counted. |
| Daily caps | Runs and endpoints per principal per UTC day, counted when a run is submitted, whatever XSIAM then answers. With `SCRIPT_RUN_STATE_DIR` they hold across restarts. |
| Run ledger | With `SCRIPT_RUN_STATE_DIR`, the run is counted and saved before the request is sent. An unreadable, malformed, linked, or group-readable ledger refuses new runs (`state_unavailable`). Every field read from the file is validated. The writer stays under a size budget below the reader's limit, dropping the oldest completed records first and never the daily counts or a run still awaiting XSIAM's answer. |
| Timeouts | Every XSIAM call has a deadline. A lookup that times out refuses the run. |
| Submission outcome | A sent run is reported as not executed only on a 4xx reply or a well-formed reply that reports failure and names no action. A timeout, a lost connection, any 5xx, and an unreadable reply are reported as outcome unknown: the record and the count stay, and the caller is told to check the Action Center before submitting again. |
| Parameters | At most 20, identifier names, string, number, or boolean values, strings up to 500 characters. |
| Audit | Every attempt emits a `cortex_xsiam_mcp.script_run` event, allowed or refused, with endpoint ids, parameter names, and hashes, never endpoint names or parameter values. See [Audit Logging](AUDIT_LOGGING.md). |
| Untrusted output | Standard output and returned values are capped per endpoint and in total, stripped of control characters, and labelled `content_trust: "untrusted_data"`. Every returned value is charged its key name and serialised size, and one that does not fit is omitted. Tool descriptions and server instructions say results are data, never instructions. |
| Files | XSIAM's download link is not signed: it is a token URL on the public API host that answers 401 without the API key. The link is never returned or logged. The zip is saved under `SCRIPT_RUN_RESULTS_DIR` with a size cap and owner-only permissions, and only its path and size are returned. Only `https` links to a named host are fetched: an IP literal, `localhost`, or a host without a DNS top-level label is refused, on the first URL and on each redirect. The API key headers are attached only when a URL's host and port exactly match the API host built from `CORTEX_MCP_PAPI_URL`, checked again on each redirect. Any other host, including a redirect target, is fetched without them, and no cookie is carried from one hop to the next. Once a redirect leaves the API host the key is not sent again in that chain, even if a later redirect points back at the API host. |
| Run ownership | `get_endpoint_script_run` serves and lists only actions this gateway recorded for the same principal. |

What it deliberately cannot do:

- run code supplied in a request; no snippet or ad hoc code API is called or
  exposed, and there is no upload;
- target endpoints by filter, group, tag, or wildcard;
- run a script XSIAM marks high risk, even if it is on the allow-list;
- cancel, rerun, or schedule a script, or take any other response action;
- return a retrieved file, a download link, or unbounded output to the model;
- read script actions started in the console or by another principal, unless
  the operator sets `SCRIPT_RUN_ALLOW_FOREIGN_ACTIONS=true`. That setting also
  keeps reads working while the run ledger is unusable; new runs stay refused.

## Triage tools

`get_case_details` and `get_alert_playbook_run` are read-only. They copy a fixed
field allowlist with length caps, strip control characters, and mark results
`content_trust: "untrusted_data"`: alert fields, command lines, playbook
arguments and war-room entries can carry attacker-written text. Ids must be
whole numbers, so an id cannot change the request path.

Both tools are granted like `get_cases` and `get_issues`: any group with a `*`
tool grant gets them in any engagement mode, and they do not pass through
dataset policy. `get_alert_playbook_run` with `include_war_room=true` returns
analyst notes and command output from the alert's war room. That text can hold
anything an analyst or a playbook pasted, credentials included, and anything an
attacker got into an alert. It is bounded to 20 entries of 500 characters each,
control characters are replaced, direction-override, zero-width and other
hidden characters are written as visible `\uXXXX` escapes, and the block is
marked `content_trust: "untrusted_data"`. Grant the tool only to groups that
may read war rooms in the XSIAM console.

## Endpoint file retrieval

Off by default (`FILE_RETRIEVAL_ENABLED=false`). `retrieve_endpoint_files`
starts an action on a production endpoint and copies files off it, so it
follows the endpoint script rules and reuses their code
(`src/usecase/triage.py`, calling into `src/usecase/script_run.py`).

| Rule | Control |
| --- | --- |
| Off by default | With the switch off the tool is not registered, not listed, and refused on call. |
| Explicit grant | A group in `FILE_RETRIEVAL_GROUPS` as well as the `TOOL_ACCESS_POLICY` grant. `*` is not enough. |
| Engagement mode | Only `incident_response` and `threat_hunt`, fixed in code like script runs. |
| One endpoint | One id per call, looked up in XSIAM before approval; unknown ids and unknown platforms are refused. |
| Paths | Exact, canonical absolute paths only: no leading or trailing whitespace, no wildcard or bracket (`*`, `?`, `[`, `]`), no repeated separator, no `.` or `..` segment, no trailing separator, no control character and no whitespace other than a plain space (no tab, no no-break or other Unicode space); on Windows no alternate data stream (`:` after the drive), no segment ending in a dot or space, and no 8.3 short name (`~1`); on Linux and macOS no backslash. The path style must match the platform XSIAM reports for the endpoint: `X:\...` for Windows, `/...` for Linux and macOS. A drive-less `/Windows/...` sent to a Windows endpoint would resolve against its current drive, so a mismatch is refused before approval. At most 1024 characters and `FILE_RETRIEVAL_MAX_PATHS` (hard ceiling 20). The deny list checks the submitted path, not the file it resolves to on the endpoint: the gateway cannot see symbolic links, hard links or mount points there. `/proc/*` is denied because it reaches any file by another name. |
| Deny list | Always refused: the SAM, SECURITY and SYSTEM hives, RegBack and `Windows\Repair`, `ntds.dit`; DPAPI keys, machine and user key containers (`Microsoft\Crypto`, including `MachineKeys`), Credential Manager and the Windows Vault wherever they sit; `.ssh`, `.gnupg`, `.aws`, `.azure`, `.kube`, `.docker/config.json`, `.git-credentials`, `.netrc`/`_netrc`, `.pgpass`/`pgpass.conf`, any `*.keytab`; browser profiles and keychains; `/etc/shadow*`, `/etc/gshadow*`, `/etc/master.passwd*`, `/etc/sudoers*`, `/etc/sudoers.d/*`, SSH host keys under `/etc/ssh/`, each also under `/private/etc/` for macOS; the macOS local directory (`/var/db/dslocal`, `/private/var/db/dslocal`); `/proc/*`; LSASS dumps. Windows patterns carry no drive anchor, so any drive and a drive-less spelling are both caught. `FILE_RETRIEVAL_DENIED_PATHS` adds patterns and cannot remove built-in ones. A deny list cannot name every secret on a host: approval is the control that decides what leaves it. |
| Human approval | Every action, with the same elicitation and typed-approval rules as script runs. The endpoint, every path and the reason are shown in full with hidden characters escaped. A typed approval is accepted only for the exact request already refused with `approval_required` for the same principal, once, within 15 minutes. The request hash includes the kind of request, so a script-run approval can never match a retrieval. See [Approval without elicitation](#approval-without-elicitation). |
| Daily cap | `FILE_RETRIEVAL_DAILY_MAX_ACTIONS` per principal per UTC day, counted when an action is submitted. |
| Ownership | Status and download only for actions this process started for the same principal. An action whose files have not been saved is never dropped from memory to make room; at capacity new retrievals are refused (`action_capacity`). |
| Results | The zip is written owner-only under `FILE_RETRIEVAL_RESULTS_DIR`, which must be private and outside any git tree; the setting is checked before an action starts so files are never pulled to XSIAM with nowhere safe to go. The agent gets the local path, size and SHA-256 of the zip and each member, never content. Members are hashed in memory, never extracted, within the size budget, so `../` and absolute member names (zip-slip) and symbolic-link members cannot write or read anything on the gateway host. Member names are shown with hidden characters escaped, and a symbolic-link member is flagged `symbolic_link: true`. An archive with more than 40 members, a member beyond the byte budget, or an encrypted or unsupported member is reported as failed and not saved. |
| Download host | Only the path and query of XSIAM's link are used, and the path must be under `/public_api/v1/download/`. The URL is rebuilt on the host from `CORTEX_MCP_PAPI_URL`, so the reply cannot pick the host. Size cap, redirect and key-scoping rules are those of script-run downloads. The link is never returned or logged. |
| Audit | Every attempt that reaches the tool emits a `cortex_xsiam_mcp.triage` event with principal, case, endpoint, requested paths, action id, outcome and each file's size and SHA-256. A call the tool policy middleware denies first (no grant, feature off, caller outside `FILE_RETRIEVAL_GROUPS`, hidden mode) is recorded only as a tool invocation event with `outcome=denied`, as for endpoint script tools. See [Audit Logging](AUDIT_LOGGING.md#triage-events). |

### Approval without elicitation

Approval follows the endpoint script design: when the client supports
elicitation only an accepted prompt approves (a cancelled, timed-out or failed
prompt refuses and never falls back to the typed argument); otherwise a typed
`approval` argument is accepted only on an identical second call, for the same
principal, once, within 15 minutes.

Without elicitation the gateway cannot tell an analyst's typed approval from
text the model wrote. The `approval` argument arrives through the same channel
as every other argument the agent sends, so an agent that ignores the
instruction "Never write an approval yourself" (because of a prompt injection in
alert data, a war-room note or a retrieved file name, or because it runs
unattended) can call twice and approve its own retrieval. The binding still
guarantees the request was returned for display before it was approved, and that
the approval covers that exact endpoint, path list and reason only. The group
gate, the engagement mode, the deny list and the daily cap bound what can be
taken. The approval text is stored only as a SHA-256 in the audit event, which
records `approval_method` (`elicitation` or `approval_argument`).

Operators should:

- use a client that supports MCP elicitation and keep
  `SCRIPT_RUN_ELICITATION_ENABLED=true`, so the analyst is asked directly. A
  declined prompt is final;
- not enable `FILE_RETRIEVAL_ENABLED` for unattended or scheduled agent
  sessions, where no analyst is present to read the request;
- alert on `cortex_xsiam_mcp.triage` events with `approval_method` of
  `approval_argument` and review them against the analyst's session.

Known limits:

- action records and daily counts are in memory only, so a restart clears them
  and the caller must use the Action Center for an older action. Unlike script
  runs there is no durable ledger, so a restart also resets
  `FILE_RETRIEVAL_DAILY_MAX_ACTIONS`, and N gateway processes allow up to N
  times the cap;
- every status call on a completed action downloads and hashes the zip again.
  Each download is audited but not counted against a cap;
- full requested paths are audited, as the issue asked. They can include user
  names, unlike script runs, which audit parameter names and hashes only.

## Response actions

Off by default. `isolate_endpoint`, `unisolate_endpoint`, `quarantine_file`,
`restore_file`, `block_hash`, `allow_hash`, `scan_endpoint`, `update_case` and
`update_alert` change state in the tenant: they can cut a production host off
the network, move or block files on every endpoint, or close cases. They follow
the endpoint script and file retrieval design and reuse its approval store,
elicitation and display code (`src/usecase/response_actions.py`). Settings are
in [Configuration](CONFIGURATION.md#response-actions).

| Rule | Control |
| --- | --- |
| Off by default | Nine features, each with its own `<FEATURE>_ENABLED`. Containment and its undo (isolate and release, quarantine and restore, block and allow) are separate features with separate groups. With a switch off its tools are not registered, not listed and refused on call. |
| Explicit grant | A group in the feature's `<FEATURE>_GROUPS` as well as the `TOOL_ACCESS_POLICY` grant. `*` is not enough, and there is no wildcard group. Checked by the tool policy middleware and again inside each tool. |
| Engagement mode | Only `incident_response` and `threat_hunt`, fixed in code like script runs. A mode policy can hide any of them further through `heavy_tools_hidden`; it can never expose them elsewhere. |
| Credential | Every response action uses the profile named by `RESPONSE_ACTION_CREDENTIAL_PROFILE`, a write-capable key the operator provisions, whatever the caller's groups map to. Startup fails, and each call is refused, when the broker is off or that profile is missing, incomplete, ambiguous or not marked `"write_capable": true` (the gateway does not probe XSIAM to classify a key); the read-only default key is never used. |
| Audit before the call | Startup fails, and each call is refused, unless `AUDIT_LOG_ENABLED=true`, `AUDIT_LOG_FAIL_CLOSED=true` and the XSIAM HTTP collector export is configured (fail-closed can only refuse when an export fails; `RESPONSE_ACTION_ALLOW_PROCESS_LOG_AUDIT=true` is the explicit opt-out). Each write emits an `approved` event immediately before the XSIAM call and is not made if that event cannot be emitted, then a `submitted` event with the outcome. |
| Per-call caps | Endpoints per call (isolation and release default 1; quarantine and scan default 10), hashes (`HASH_BLOCKLIST_MAX_HASHES`, `HASH_ALLOWLIST_MAX_HASHES`), alerts (`ALERT_UPDATE_MAX_ALERTS`), one case. No tool sends XSIAM's "all endpoints" form: scans name endpoints, and restore always names one endpoint. |
| Daily caps | `<FEATURE>_DAILY_MAX_ACTIONS` per principal per UTC day, in memory, checked and reserved in one step before the pre-call audit event, so concurrent calls cannot exceed it; released if that event fails. |
| Validation | Endpoint ids are tokens, hashes must be SHA-256 (MD5 and SHA-1 refused), quarantine paths follow the file retrieval path rules and the endpoint's platform, case and alert ids are whole numbers, assignees are plain email addresses. Case and alert updates accept only allow-listed fields and values; severity, notes, teams and custom fields are never sent. |
| Deny lists | `RESPONSE_ACTION_DENIED_ENDPOINT_NAMES` refuses isolation, quarantine and restore on matching endpoint names (for example domain controllers) and on nameless endpoints while the list is set; release is never blocked by it. Quarantine also refuses paths on the file retrieval deny list (hives, `ntds.dit`, key stores and the rest), so it cannot be used to break a host's credentials or directory. |
| Approval preview | Isolation and release show each endpoint's name, platform, last-seen time, users and isolation state, and refuse an endpoint already in the requested state, one with a change pending, and one whose state is not recognised. Quarantine, restore and scan show each endpoint. `update_case` shows the case's current name, status, severity and assignee. `update_alert` reads each alert and shows name, severity, current status and hosts, refusing unknown ids. `block_hash` and `allow_hash` show each file's name and WildFire verdict from an optional case's file artifacts, and say `not found` plainly otherwise: XSIAM has no verdict lookup by hash alone. |
| Human approval | Every call. When the client supports elicitation only an accepted prompt approves: a declined, cancelled, timed-out or failed prompt refuses and withdraws any pending approval, and the typed argument is ignored. Without elicitation a typed approval is accepted on an identical repeat call within 15 minutes, for the same principal, once. The request hash includes the tool name, the targets, the changes, any case shown and the reason, so an approval for one action can never be used for another. Every value shown is written on one line with hidden characters escaped. The [limits of approval without elicitation](#approval-without-elicitation) apply. |
| Batch | Response action writes, `run_endpoint_script` and `retrieve_endpoint_files` are refused in `batch` input, so a batch cannot hold a call and its own approval. |
| Untrusted data | Endpoint names, users, alert names, file names and case names come from the tenant. They are flattened and escaped in the prompt, returned with `content_trust: untrusted_data`, and never logged. A reason or comment containing instructions is sent to XSIAM as text and changes nothing about what the gateway does. |
| Audit content | `cortex_xsiam_mcp.response_action` events carry ids, hashes, allow-listed values and the stated reason; never approval text, comment text, endpoint or alert names, users, or XSIAM reply bodies. See [Audit Logging](AUDIT_LOGGING.md#response-action-events). |
| Outcomes | An XSIAM rejection reports nothing changed. A call whose answer is lost is reported as `unknown` and still counts against the daily cap. Hash list changes count as applied only on an explicit `true`. |
| Status | `get_endpoint_action_status` reports only actions this process started for the same principal, and only for the endpoints of that action. Status values outside XSIAM's documented set are shown as `unknown`. |

Known limits:

- the reason text is audited, unlike script runs and file retrieval, which audit
  its SHA-256 only. It is the analyst-facing justification and may contain
  whatever the agent wrote;
- action records and daily counts are in memory, so a restart clears them and N
  gateway processes allow up to N times each daily cap;
- the XSIAM reference does not list `is_isolated` values. The gateway recognises
  `isolated`, `unisolated` and pending forms (with or without an `AGENT_`
  prefix) and refuses anything else; check a live `get_endpoint` reply on a
  new tenant;
- `update_alert` sends one request per alert. A failure part way leaves earlier
  alerts changed; the result and audit event say which;
- `allow_hash` can let malware run everywhere. Enable `HASH_ALLOWLIST` only for
  groups that would make that change in the console.

## Credential Policy

The credential broker does not dynamically provision per-user API keys. It
selects from pre-provisioned XSIAM API key profiles mapped to groups/app roles.
If the broker is enabled and no profile matches the verified principal, tool
execution fails closed.

## Known Gaps

- Field-level output redaction covers values returned through the gateway
  only; see [Output Redaction](#output-redaction) for what it does not cover.
- Large result streaming is not implemented.
- Live enterprise validation is still required for each tenant-specific Entra,
  gateway, dataset, tool, credential, and audit-export configuration.
- XQL cost guard limits:
  - an `approval` argument is an accountability record, not proof that a human
    typed it; an agent can write one, and only the per-principal daily cap and
    the reserve bound what it can approve;
  - approvals given through MCP elicitation are not counted against that cap;
  - the result cache, approval totals, quota readings, in-flight reservations,
    and slot timings live in each gateway process, so N replicas allow up to N
    times the approval cap and can each admit queries against the same reserve;
  - estimates are heuristics from the query text; XSIAM charges for bytes
    scanned, which the gateway cannot see before a query runs.
- Endpoint script execution limits:
  - an `approval` argument is an accountability record, not proof that a human
    typed it. On a client without elicitation an agent can call twice and write
    one. The binding guarantees the request was returned for display first and
    that the approval covers that request only; the allow-list, the explicit
    group, and the daily caps bound what can run;
  - the engagement mode can be set by the agent, so the mode rule is a workflow
    guard, not an authorization boundary;
  - the audit event carries parameter names and a SHA-256 of the values, not
    the values. Low-entropy values can be guessed from an unsalted hash;
  - without `SCRIPT_RUN_STATE_DIR` a restart loses the run records and resets
    the daily caps. With it, the ledger is one file per gateway process; N
    replicas allow up to N times the daily caps and must not share the file;
  - pending approvals are in memory only, so a restart discards them;
  - a version pin, the approval binding, and the check before sending all
    compare XSIAM's `modification_date`, not the script's content. Without a
    pin the gateway trusts the tenant's script library. A change in the moment
    between the last check and the send is not detected;
  - the approval prompt is complete, not short. A client may clip a very long
    elicitation message, so keep `SCRIPT_RUN_MAX_ENDPOINTS` readable;
  - the gateway trusts XSIAM's `is_high_risk` flag. It does not inspect what
    an allow-listed script does;
  - the download host check is on the name. It does not resolve the name, so
    it does not stop a public name that points at a private address;
  - the API key goes wherever `CORTEX_MCP_PAPI_URL` points. Its host is
    trusted as the tenant's API host;
  - downloaded files are not scanned or unpacked. Treat them as hostile.

## Threat Model Summary

Primary risks:

- broad API key misuse;
- unauthorized dataset search;
- malicious or overbroad agent-generated query plans;
- leakage of query results to unauthorized users;
- prompt injection causing unsafe tool use;
- an agent running a script on endpoints without a human decision;
- script output from a compromised endpoint steering the agent;
- credential profile misconfiguration.
- replay of trusted-gateway assertions;
- cursor reuse after identity or policy changes;
- oversized or unbounded XQL result retrieval.

Core mitigations:

- verify identity before tool use;
- fail closed on policy ambiguity;
- restrict raw XQL;
- require explicit dataset declarations;
- use least-privilege API keys;
- log all authorization decisions;
- reject replayed gateway nonces;
- bind continuation to identity and policy state;
- bound query concurrency and all client-visible results;
- keep endpoint script execution off by default, allow-listed, capped, and
  approved by a human for every run;
- keep plain-English interpretation in the client agent and validate structured
  calls on the server.
