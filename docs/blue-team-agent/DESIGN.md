# Blue Team Agent: Design

Draft for review. It answers the [requirements](REQUIREMENTS.md) with what the
[landscape](LANDSCAPE.md) found. Story ids in brackets point back to the
requirements.

## Recommendation

Build in two phases around one incident record, smallest part first.

Phase 1 is a toolkit that a person drives from an agent session, as they do
today. It starts with playbooks written as skills on the gateway as it stands,
with no new code. A shared record service comes next, cut to what that first
use shows is needed. Each further part, such as a check, a graph read or a
hook, is built when a measure shows the need. A model picks the next step and
the person steers it.

Phase 2 is the harness: triggers, a coordinator, an identity for each role, a
verifier gate on every finding, sweeps on a timer and a liaison on the incident
call. Each part is built when phase 1 measurements show that a person driving
the toolkit is the limit, and left out when they do not.

A harness built first could turn out more complex, more brittle and slower than
a person driving a session, and it would fix the limits of today's models into
code. Phase 1 gives its first results from playbooks and settings on top of
the gateway as it stands, before any new service is built. It then measures
where the person is the bottleneck and keeps the investigation steps as text,
which a better model needs less of.

| | Phase 1: toolkit | Phase 2: harness |
| --- | --- | --- |
| Who picks the next step | A model in a person's session, steered by that person | A coordinator loop running the same playbooks, with people approving |
| Starts when | A person opens a session | A trigger fires, a timer ticks or a call opens |
| New code | None in stage 0. Then a thin record service and an approval console, and further parts each on a measure. | Coordinator, triggers, timer, role identities, liaison and transcript feed |
| Instructions | Playbooks as skills, role definitions and a session profile | The same files |
| Controls | The gateway and the record service enforce theirs in code. Role separation and outbound access rest on the client. | Role separation, outbound access and approval are enforced outside the model |
| Done when | Measures are recorded over an agreed number of cases | Each part passes its exit test on a replay case |

Both phases share the record, the gateway, the playbook text and the replay
cases. Phase 2 changes who drives and adds the controls that unattended
running needs.

Reuse this gateway for XSIAM access. Stage 0 uses it unchanged. The record
service needs one gateway change first: an audit interface that gives a
receipt for each query (decision 6). Phase 1 runs in the MCP client the team
already uses. Phase 2 reuses the Claude Agent SDK on a host you control for
unattended runs, and a Teams chat agent for the first step onto the call.

```mermaid
flowchart LR
  Driver["Responder<br/>drives the session"]
  Lead["Incident lead<br/>and report readers"]

  subgraph Session["Any MCP client"]
    Main["Main session"]
    Subs["Subagents or second sessions:<br/>investigator, verifier, reporter"]
  end

  subgraph Text["Instructions, kept as reviewed text"]
    Skills["Playbooks as skills"]
    Roles["Role definitions"]
    Profile["Session profile"]
  end

  subgraph Code["Code, no model"]
    Gateway["XSIAM MCP gateway<br/>policy, budget, audit"]
    Record[("Incident record service<br/>schema, evidence checks,<br/>history, gap rules, renderers")]
    Console["Console for<br/>person-only acts"]
  end

  Sources["Other read-only source servers<br/>Uploaded logs and screenshots"]
  Views["Views: registers, timelines,<br/>diagrams, reports"]

  subgraph Later["Phase 2, each part on evidence"]
    Coord["Triggers and coordinator"]
    Liaison["Liaison on call and chat"]
    Timer["Sweep timer"]
  end

  Driver --> Main
  Main --> Subs
  Skills -. "loaded by" .-> Main
  Roles -. "define" .-> Subs
  Profile -. "limits tools of" .-> Main
  Main -- "read-only queries" --> Gateway
  Subs -- "read-only queries" --> Gateway
  Subs --> Sources
  Main -- "typed writes<br/>citing evidence" --> Record
  Subs -- "typed writes<br/>citing evidence" --> Record
  Gateway -. "query receipts" .-> Record
  Record -- "rendered by code" --> Views
  Lead --> Views
  Lead -- "confirms, corrects" --> Console
  Console --> Record
  Coord -. "starts sessions with the<br/>same playbooks and tools" .-> Main
  Liaison -.-> Record
  Timer -.-> Record
```

The requirements' phase column orders stories by interface: the record and less
prompting, then chat and the call, then scheduled hunts and action proposals.
The phases here order the build by how much runs without a person.
[Story coverage](#story-coverage) joins the two.

## Code holds the record and the rules, and text holds the investigation steps

An incident is made of the same things from case to case: entities, events,
evidence, findings, leads and decisions. The order of work differs in every
case and shifts with each model release. This design assumes that code which
scripts that order would be brittle, so phase 1 keeps the order out of code.

| Part | Form | Why this form |
| --- | --- | --- |
| XSIAM gateway | Code, already built | Tool policy, dataset policy, budget and audit have to hold whatever a model asks for |
| Record service | Code | State has to outlive a context and be shared by sessions. Evidence checks, history and label rules cannot rest on an instruction. |
| Renderers and report check | Code, inside the record service | A view is built from one revision of the record and says which. A model that redraws a diagram can drop or invent an edge. |
| Gap rules | Code, inside the record service | Finding what is absent is a query over the record. It costs nothing to rerun, and the baseline shows the model misses things until asked. |
| Leads | Stored by the record service, with no queue logic | The open list is what a handover, a second session and the phase 1 measures all read. Order and assignment stay with the driver. |
| Console | Code, outside anything the session can run | A person-only act needs a path the model does not hold |
| Replay cases | Data, scored by hand at first | Phases, playbook changes and models are compared on the same cases, scored the same way |
| Playbooks | Skill text | The steps change with the incident, the tenant and the model. Text is cheap to change. |
| Role definitions | Text and client settings | A role is a brief and a tool list. The client supplies the separate context. |
| Session profile, capture and count hooks | Client settings | Which servers and tools a session may hold, and what code runs around its tool calls |
| Driver | A person in phase 1 | Picks the next step |

Phase 1 leaves out the coordinator loop, lead priority and assignment, the
timer, automatic leads from playbooks, the verifier gate on every finding, an
identity for each role, the liaison and the transcript feed.

Each prompt used today maps to a part in each phase.

| Prompt today | Phase 1: toolkit | Phase 2: harness | Stories |
| --- | --- | --- | --- |
| "Start on this case" | One prompt loads the `first-hour` playbook: scope, log health, entity resolution, first timeline | A trigger starts the same playbook | AUT-1 |
| "What about this host or account" | The entity playbook for that type. `gaps()` lists entities with checks outstanding. | Each new entity opens the standard leads for its type | AUT-2, AUT-3 |
| "Check again" | The `verify-finding` and `sweep` playbooks, on request and where policy requires a verdict | The verifier before reporting and the sweeps on a timer | AUT-4, AUT-5 |
| "There is a new indicator, redo it" | The record marks what depends on a changed item, and the session re-tests it | A record change re-opens the findings that depend on it | AUT-6 |
| "Run these in parallel" | The session starts one investigator subagent per lead | The coordinator runs one investigator per lead | INV-3 |
| "Update the timeline and the diagram" | The record service re-renders after each write | The same | REC-6, REC-7 |
| "Keep the indicator list. Is there an alert for each?" | The `indicators` playbook keeps the register, back-tests each indicator and drafts a rule for a person to load | The same, on a timer | REC-11, HUNT-5 |
| "Write the situation report" | The `situation-report` playbook fills the template from the record | The reporter fills the template from the record | REP-1 |
| "Someone on the call asked" | The person relays it, and the lead is marked as a call request | The liaison hears the request | CALL-2 |
| "Carry on from yesterday" | The `handover` playbook starts a new session from the record | Every run is briefed from the record | CTL-7, REP-4 |

## The record holds the state

Driven by hand, the state of an investigation sits in a chat context and in
files a person asked for. A long incident outgrows one context, parallel agents
cannot see each other's findings, and a diagram drawn at 10:00 is wrong by
14:00.

In both phases a session or an agent run starts from the record and writes
typed results back. Evidence is stored as it is collected, so a crash costs
only the unfinished reasoning on one lead (CTL-7). In phase 1 that holds from
the point a session registers a result. A query that ran and was not yet
registered leaves a trace in the gateway's audit events: the tool, the
dataset, the time, the names of the filter fields and a hash of the arguments.
The event holds no filter values and no time window
(`src/usecase/audit.py`), so the query cannot be rebuilt from it. The next
session sees that a query ran with no registered result, works the lead again
from the record and asks the query afresh. A second run can return different
rows, and the rows of the first run are held only where capture is on.

A model with a longer context eases only the first of the problems of working
by hand. Two responders, two subagents, the next shift and an auditor still
need one place that holds the state.

The record service is code and calls no model, like the gateway. It validates
each write against the schema, refuses a finding whose evidence it cannot
find, keeps an append-only history and enforces who may set which label.

```mermaid
erDiagram
  INCIDENT ||--o{ LEAD : tracks
  INCIDENT ||--o{ ENTITY : registers
  INCIDENT ||--o{ EVENT : records
  INCIDENT ||--o{ DECISION : logs
  LEAD ||--o{ FINDING : produces
  FINDING ||--o| VERDICT : "checked by"
  FINDING }o--|{ EVIDENCE : cites
  VERDICT }o--o{ EVIDENCE : "checks cite"
  FINDING |o--o{ EVENT : "accepted as"
  FINDING |o--o{ RELATIONSHIP : "accepted as"
  FINDING |o--o{ LABEL_CHANGE : "accepted as"
  EVENT }o--o{ EVIDENCE : cites
  ENTITY ||--o{ LABEL_CHANGE : "status history"
  ENTITY ||--o{ RELATIONSHIP : "source or target"
  EVENT }o--o{ ENTITY : "actor or target"
  EVENT ||--o{ EVENT_LINK : "cause or effect"
  FINDING |o--o{ EVENT_LINK : "accepted as"
  DECISION }o--o{ ENTITY : concerns
  INCIDENT ||--o{ INDICATOR : lists
  INDICATOR }o--o{ ENTITY : "seen on"
  INDICATOR }o--o{ EVIDENCE : cites

  INCIDENT {
    string case_id
    string mode "incident, hunt or exercise"
    string status
    string policy "tuning rules and their version"
  }
  LEAD {
    string question
    string origin "playbook, finding, sweep, call or person"
    int priority
    string state "open, working, answered or dead end"
    string playbook_check
    string claimed_by
    string coverage "datasets, windows and entities searched"
  }
  FINDING {
    string claim
    string basis "observed or inferred"
    string state "proposed, verified, accepted, disputed or retracted"
    string confidence
  }
  VERDICT {
    string result "stands, conflict or unsupported"
    string checks_run
  }
  EVIDENCE {
    string kind "query result, tool call, file, screenshot, transcript or statement"
    string source_tool
    string query_id
    string sha256
    string capture "audit match, pending match, unmatched, bytes held or session relay"
    string execution "fresh or served from cache"
    datetime collected_at
  }
  INDICATOR {
    string type "hash, domain, URL, address, account, command line or other pattern"
    string value
    string category "stage of the attack it marks"
    string priority
    string confidence
    string source "this case or outside intelligence"
    string tier "alert, hunt only or context"
    string detection "none, drafted, live, verified or retired"
    datetime first_seen
    datetime last_seen
    date review_by
  }
  ENTITY {
    string type "person, identity, device, system, software, service, network, credential or data"
    string status "one of seven labels"
    string role "victim, pivot or attacker infrastructure"
    string owner
  }
  RELATIONSHIP {
    string type "logged on to, moved to, accessed, exfiltrated to"
    datetime first_seen
    datetime last_seen
  }
  EVENT {
    datetime time_utc
    string time_basis "source clock and how exact"
    string basis "observed or inferred"
    string track "attacker or responder"
    string technique "ATT&CK id"
    string summary
    string source "finding, call or person"
    string state "proposed or confirmed"
  }
  EVENT_LINK {
    string type "led to"
    string basis "observed or inferred"
  }
  LABEL_CHANGE {
    string from_status
    string to_status
    string changed_by
    string reason
    string confirmation "console, or elicitation on a trial"
  }
  DECISION {
    string text
    string owner
    string state
    string source "call, chat or person"
    datetime decided_at
  }
```

- One event table carries both timelines. `track` separates attacker from
  responder, and the combined timeline is a merge by time (REC-6). The STIX
  incident extension makes the same split between Event and Task.
- An event that a source shows directly is an observation. It cites its
  evidence and has no review step of its own. An inferred event is filed as a
  finding, because an interpretation needs review. Views and graph reads show
  both from the moment they are written, marked observed or inferred and with
  their state, and only an accepted item enters a report for readers outside
  the response team. A responder event can
  also come straight from a person or, in phase 2, from the call: it cites the
  statement, transcript or chat line as evidence, starts as proposed and is
  confirmed by the incident lead at read-back (CALL-3). Decisions are captured
  the same way and record their source.
- A `led to` link joins an attacker event to the next step it made possible.
  It is an inference, so it is filed as a finding and checked like any other.
- An event time records its source clock and how exact it is, because clocks
  drift and some times are estimates. The service flags a `led to` link whose
  cause is later than its effect by more than that margin, and a person can
  keep the link with a reason.
- An address or a host name names an entity only within a namespace and a
  time window, so aliases are matched on both. A person merges two entities,
  and the merge is a new row that keeps both histories.
- A person can write an event, relationship, link or label change directly
  with a reason, so the link to a finding is optional (REC-10).
- Credentials and data stores are entity types, so the credentials and data
  registers (REC-3, REC-4) are filtered views with extra fields for rotation
  state, volume and classification. A credential entry names the credential
  and never holds its secret value.
- An indicator is a pattern to match, such as a file hash, a domain or a
  command line. It is its own item, because an entity label such as
  `contained` does not fit it
  ([indicators](#indicators-are-a-register-and-alerting-is-checked-against-it),
  REC-11).
- Evidence is stored once and cited by id (CTL-5). The next section says how
  each kind is checked.
- `mode` keeps exercises apart from incidents (EX-1).
- An Attack Flow file, built from the `led to` links, is a stage 1b part. A
  STIX 2.1 bundle follows in phase 2.

### The service checks evidence itself

A session can send any text as evidence. Where code can check a piece of
evidence, the record service checks it and does not rely on what the session
says.

- XSIAM queries are cited by the gateway's `query_id`. The record service
  accepts one only against a receipt from the gateway: the call id, the
  principal, the case, the tool, the dataset, when the query ran, its outcome
  and whether the result came fresh from XSIAM or from the gateway's cache.
  It copies the tool, dataset and time from the receipt.
- The gateway's audit events carry part of a receipt today. The event at the
  end of a tool call has the principal and the case id. It carries the
  `query_id` where the tool returns it at the top level of its result, and
  for a helper it lists each query the helper ran. A successful
  `query_dataset` returns its id under `provenance`, and the event does not
  copy that field. A helper's list has no cache flag and no units
  (`src/service/cortex_mcp/audit_middleware.py`). So the record service needs
  a gateway change before stage 1a: an audit interface that gives the whole
  receipt for typed queries, continuations, helpers, failures and cache hits
  (decision 6).
- The gateway's `record_fact` is a looser check and no model for this one. It
  takes any query id recorded in the session or the case file, whatever case
  the query ran under and whether it succeeded (`src/usecase/engagement.py`).
  Stage 0 uses it knowing that.
- Other gateway results with no query, such as `get_case_details`, are matched
  by call id. Tool, principal and case cannot tell two calls apart.
- Files and screenshots are hashed by the service. The session supplies a
  reference and never a hash. A path on a responder's workstation is not
  enough, because the service cannot read it, so a file reaches the service by
  a bounded upload or from a shared case folder (decision 6).
- Results from other source servers and statements from people are stored as
  the session supplied them and marked `session relay` in every view, unless a
  capture hook delivered the bytes.

A receipt holds no result rows. For an XSIAM query the record therefore holds
a checked pointer and not the rows, unless capture is on. A pointer shows that
a query ran. It does not show what the query returned, so a view marks such
evidence as a pointer and a reader cannot inspect it. Capture is a tool hook
that posts each result to the record service in code. It posts in the
background with a short time limit, so a slow record service does not hold up
a tool result. It is optional in phase 1, because it needs a client with
hooks, and always on in phase 2 (decision 6).

### Phase 1 needs few fields

Stage 1a builds the tables it needs and no more. Phase 1 requires only the
fields that make an item usable and checkable.

| Item | Required from the caller | Optional | Set by the service |
| --- | --- | --- | --- |
| Case | `case_id`, mode | Title | Status, roster, policy |
| Entity | Type, name | Aliases, role, owner, register fields | Status, starting at `needs investigation`, and its history |
| Evidence | Kind, reference | Note | Source tool, collected time, hash, capture |
| Finding | Claim, basis, confidence, one or more evidence ids | Lead | State, writer, time |
| Verdict | Finding, result, and a check for `stands` | Note | Writer, time |
| Event | UTC time and how exact it is, track, summary, basis | Actor, target, technique | State, source |
| Indicator | Type, value, source, evidence | Category, priority, confidence, tier, entities, first and last seen, review date | State, version history, who set the detection state |
| Relationship | Source entity, target entity, type | First seen, last seen | State |
| Event link | From event, to event | | Type, basis from its finding |
| Label change | Entity, new status, reason | | Old status, who changed it, confirmation |
| Decision | Text, time decided | Owner, entities, source | State |
| Lead | Question, origin | Entity, playbook check, priority | State, who claimed it |

`case_id` uses the gateway's format, so one id names the case in the record, in
`set_engagement` and in the gateway's audit events.

An observed event or relationship carries its evidence and its state itself.
The service creates a finding only for an inference: an inferred event or
relationship, a `led to` link and a label proposal. A routine observation
therefore takes one call and one review step, and the provenance that phase 2
walks is still there.

Each write carries a key, so a repeated write is stored once. A change names
the revision of the item it read, so two people who correct the same item do
not overwrite each other without knowing.

The service refuses:

- a read or write from a principal who is not on the case roster;
- a read of captured rows by a principal whose gateway grants do not cover the
  source dataset;
- a proposal with no evidence id from the same case;
- acceptance of an item whose `query_id` has no receipt for the case or whose
  query failed, and a file outside the case evidence folder;
- a stopping label, an acceptance or a correction with no approval bound to
  that item and its revision;
- a `stands` verdict that cites no check that ran fresh after the finding was
  filed and returned a result. For an item marked for re-test, the check has
  to follow the mark. A result served from the gateway's cache is a second
  read of old evidence and does not count;
- a roster change that no approver confirmed;
- a change that names a revision of an item that is no longer current. The
  caller reads again and retries;
- a change in place. A correction is a new row that supersedes the old one,
  and nothing is deleted except by the retention job;
- an agent write that would change an item a person corrected. It is stored as
  a proposal against that item (REC-10);
- a lead closed without a coverage note: the datasets, windows and entities
  searched (HUNT-2, CTL-9, INV-6);
- an unknown enum value, an over-long field, or control and hidden characters.

A local trial without the receipt feed can store query ids as `session relay`.
That setting is off in any shared deployment.

### The roster is a grant to read the case

The gateway checks dataset access for the principal who runs a query. A shared
record passes what one responder found to every other responder on the roster,
and some of them hold no grant for the source dataset. Adding a person to a
roster is therefore a decision to share that case's data with them, and the
design treats it as one (decision 15).

- An approver adds a person to the roster, and the entry records who added
  them. The case policy says who may be added.
- Findings, events, labels and registers are shared with the whole roster.
- Captured rows keep the name of their source dataset. The service returns
  them only to a principal whose gateway grants cover that dataset, and the
  others see the pointer. The gateway decides a grant from the principal's
  groups (`src/usecase/log_policy.py`), and the record service does the same
  on every read. It takes the reader's groups from the authenticated identity
  of that call and the policy from the gateway. It takes neither from a tool
  argument nor from a list stored when the rows were captured. A change to a
  person's groups therefore applies to their next read. It does not take back
  rows they have already read (assumption: the record service can read the
  gateway's dataset policy and sees the same groups the gateway does).
- Rendered files in the case folder hold the same data as the record, so the
  folder's permissions have to match the roster. Where they cannot, the
  service serves the views and writes none to a shared folder.
- Removing a person from the roster ends their reads. It does not take back
  a file they already copied.
- A principal is named with its tenant, so one account name in two tenants is
  two principals.

### A late receipt or an outage costs time, and the design says what is lost

The evidence check depends on the gateway's receipts, and a session depends on
the record service. Neither failure stops a query. Each has a cost.

- A `query_id` with no receipt yet is stored as `pending match`, and the
  service checks again as receipts arrive. After a set wait with none, the
  evidence is marked `unmatched` and each item that cites it is marked for
  re-test. An item that rests on pending or unmatched evidence shows that mark
  in every view and cannot be accepted. A slow feed therefore delays
  acceptance and nothing else.
- The record service reads receipts from the gateway's audit store on its own
  schedule. The gateway makes no call to the record service inside a tool
  call, so a record outage cannot slow or stop a query. The gateway's own
  audit export does sit in the tool path, and with fail-closed export on, a
  failed export fails the call (`src/usecase/audit.py`). The record adds
  nothing to that path. The audit store needs a stated retention period,
  longer than the longest outage the team plans for (decision 6).
- While the record service cannot be reached, the session writes each result
  to a staging file in the approved evidence folder, one entry for each
  result with the key it will be stored under. When the service returns, that
  session or the next one replays the file, and a repeated key is stored
  once. This rests on the playbook being followed, as writing to the record
  does.
- The gateway's own engagement log is not that store. It keeps a fact only
  when `record_fact` is called, it caps its history, and with the case store
  off it ends with the session.
- What is lost: anything held only in the session's context if the session
  dies during the outage, and shared leads, approvals and fresh views for as
  long as the outage lasts.
- Rendering runs after a write is stored and does not hold the write up. Each
  view carries the record revision it was built from and the time, so a
  reader can see that a view is stale. The last rendered files stay readable
  during an outage.

### Phase 2 extends the record by adding to it

| Phase 2 adds | How | Effect on phase 1 data |
| --- | --- | --- |
| Run records: role, service identity, model and spend for each agent run | A new table, and a nullable run id on each write | Phase 1 rows have no run and keep the person as writer |
| Lead priority rules, assignment and time limits | Nullable columns on the lead | Unset on old leads |
| A verdict before every acceptance from an unattended run | A floor that applies to every case from the day it is switched on | Old cases keep their history. An unattended run on an old case meets the new rule. |
| The liaison's disclosure view | A read scope | None |
| Events and decisions from the call, and transcript evidence | Enum values that exist from phase 1 | None |
| A STIX 2.1 export and a web view | New renderers | None |

The promise to phase 1 data is narrow: ids stay stable and every phase 1
record stays readable. Adding a table or a column is still a schema change and
is tested as one. The schema is untested until stage 1a is in use, so this
design does not rule out changing it.

Policy has two layers. The case policy is tuning: which finding classes need a
verdict and who the approvers are. Each acceptance records the policy version
it was made under, so history can be explained. The floor is mandatory and
applies to every case at the time of the act, old or new: the verdict rule for
unattended runs, the approval boundary and any fix to an approval route found
to be unsafe. Changing the policy of an open case is a person-only act and is
logged. The first phase 2 exit test opens and renders a phase 1 case unchanged.

## A finding has a state, and policy sets who must check it

```mermaid
stateDiagram-v2
  [*] --> Proposed: a session or agent files a claim with evidence
  Proposed --> Verified: verifier cannot refute it
  Proposed --> Disputed: verifier finds a conflict or a gap
  Disputed --> Proposed: author revises
  Disputed --> Retracted: claim does not hold
  Verified --> Accepted: a person, or policy for low-stakes items in phase 2
  Proposed --> Accepted: a person, where policy needs no verdict
  Accepted --> Retracted: later evidence contradicts it
  Retracted --> [*]
```

The verifier gets the claim and the evidence and starts with a fresh context.
It checks that the evidence supports the claim (same entity, same time zone,
right order), runs at least one query that would contradict the claim if it
were wrong, and looks for a benign explanation. It returns `stands`,
`conflict` or `unsupported` with the checks it ran (AUT-4). Slack's security
team describes the same step as a critic that scores findings against tool
evidence.

Elastic's benchmark found that models state verdicts without calling the tool
that would verify them. So the service accepts `stands` only when the verdict
cites a check whose receipt shows it ran fresh after the finding was filed and
returned a result. A check that was denied or ended in an error does not
count. Neither does a result served from the gateway's cache, which returns
the old query id and runs nothing (`src/usecase/xql_executor.py`). The rule
shows that a check ran. It does not show that it was the right check, so a
person still reads the verdict for the classes that matter.

| Rule | Phase 1 | Phase 2 |
| --- | --- | --- |
| A verdict is needed before acceptance | For the label `compromised`, entries in the data register, `led to` links and any item cited in a report for readers outside the response team | For every finding from an unattended run |
| Who accepts | A person, for every finding. Views show proposed and verified items with their state. | Policy for low-stakes items once verified, a person for the rest |
| Who verifies | A verifier subagent or a second session. The service cannot tell author from verifier, because both act as the same person. | A verifier role with its own identity. The service refuses a verdict from the finding's author. |
| `suspected`, `needs investigation` | Any session | Agents |
| `compromised` | A session, once a verdict stands | Agents, once a verifier agrees |
| `contained`, `recovered`, `cleared`, `not relevant` | A person | A person |

The last four labels need a person because each one stops work on the entity.
A session or agent proposes them with evidence (REC-2, REC-10).

The verdict rows apply from the stage that builds `add_verdict`, which is a
stage 1b part. Until then no item needs a verdict and none can be given. A
person accepts every finding on its evidence, the label `compromised`
included, and each view marks such an item as accepted without a verdict. How
many of those items are later corrected is the measure that decides whether
the verdict part is built.

A person-only act needs an approval boundary that a session cannot cross.
Signing the same person in twice is not one. A command-line tool under the
responder's account can be run by a session that has a shell. An elicitation
answer identifies the session and not the person who answered, and Claude Code
documents that a hook can answer elicitation with no dialog. The service takes
no confirmation as a tool argument, because a model can send one.

So a shared deployment has one approval boundary, tested before use. The
console is that boundary (decision 16).

- Its sign-in and its screen sit outside anything the session can run: a
  browser page with its own sign-in and a second factor, or a separate device.
- An approval is bound to one digest that the person is shown: the item, its
  revision, the evidence it cites and the roster and policy in force. It
  expires and it works once. If the item changes while the approval waits,
  the approval is void.
- The service takes an approval only from an approver on the case roster.
- Elicitation at the calling session is a convenience for one responder on a
  trial. It is recorded as the confirmation method and does not count as the
  boundary.
- The tests are a call from the session's shell, an elicitation answered by a
  hook, an approval sent twice and an item changed while its approval waits.

Recording the confirmation method is audit data. It enforces nothing.

The roster changes the same way. `open_case` on a new case id puts the caller
on the roster as its first responder. On an existing case it returns the
summary to a principal already on the roster and refuses anyone else. An
approver adds or removes a responder as a person-only act. The case policy
names the approvers, and no tool does (decision 8).

The policy is configuration held by the record service, and no tool changes it.
Two rules are a floor that replay results do not lower: a person sets the
stopping labels, and an item enters a report for outside readers only once a
person has accepted it. The rest is tuning (see
[scaffolding](#a-better-model-retires-scaffolding-and-controls-stay)).

The best published scores are 0.61 on investigation questions and 40% of
attack-chain steps recovered. The design assumes misses, logs each human
correction as one (LRN-2) and scores every change to the playbooks, the
harness or the model against replayed incidents (EX-3).

## The record is a graph, read through typed tools

The schema above is a graph stored in tables. Four graphs overlap in it, and
an edge holds only for its time window.

| Graph | Nodes and edges | Answers |
| --- | --- | --- |
| Entity | Entities joined by relationships | Where the attacker has been and what each identity or credential touched |
| Provenance | Evidence, findings and verdicts, and the events, relationships, links and labels accepted from them | Why the record says something, and what falls if a piece of evidence is withdrawn |
| Cause | Attacker events joined by `led to` links | The attack path in order |
| Work | Leads, and the findings and new leads they produce | What has been asked, by whom and what is still open |

Sessions and agents read these through typed tools on the record service and
get no query language. The gateway takes the same line for XSIAM: agents send
typed plans and raw XQL is limited to privileged groups. Each tool caps hops,
result size and the work it does, because listing paths can be costly even in
a small graph. An attacker who floods the record with entities therefore
cannot flood a context. A capped result says so, gives the total count and
returns a cursor for the rest, so a caller can tell a partial blast radius
from a whole one. Each call is audited against the case, and returned fields
are marked as untrusted data, because entity names and summaries began as log
content (CTL-2, CTL-3). In phase 2 a role's read scope applies to these tools
as it does to any other read, and a liaison session gets them over its
disclosure view only.

| Tool | Returns | Used for | Stories |
| --- | --- | --- | --- |
| `neighbours(entity, hops, window)` | Entities, relationships and events within a set number of hops in a time window | The brief for an investigator, which holds the part of the record around its lead in place of the whole record | INV-3, CTL-7, CALL-2 |
| `paths(from, to, window)` | Paths between two entities in which each hop starts no earlier than the one before | Lateral movement questions and the attack path view | INV-5, REC-7 |
| `reach(entity, after)` | Everything touched from an entity or credential after a given time | The blast radius of an exposed credential or data store | REC-3, REC-4 |
| `provenance(item)` | The findings, verdicts and evidence under an event, relationship, link or label | The basis of an answer | INV-1, REC-8 |
| `dependants(item)` | Every finding, event, relationship, link and label that rests on a piece of evidence or a finding | Re-testing after a retraction or a new indicator | AUT-6 |
| `gaps()` | Hits against the gap rules below | Leads for what was missed | AUT-5 |

Relationships and `led to` links enter the graph only as typed findings or
from a person, and no model builds the graph from free text. A graph read
returns proposed items marked with their state, and takes a filter for accepted
items only. Vector search is not the retrieval path, because incident
questions name an exact entity and time.

A verifier cannot find what nobody looked for. `gaps()` reports what is absent
(AUT-5, AUT-6). It starts with two rules:

- an entity marked `needs investigation` with no open lead;
- an entity whose playbook checks are incomplete.

A further rule is added when a real miss shows the need and its false alarms
have been counted on past cases. The candidates are:

- a gap in the attacker timeline longer than a set interval;
- an expected log source that is stale or missing, from the gateway's
  `dataset_health(check_expected=true)`. That tool reads a list the operator
  configures, which is empty by default, and it reports collection health
  only (`src/usecase/builtin_components/dataset_health.py`);
- a log source that no lead's coverage note names, which is the record's own
  measure of what was searched;
- an accepted finding that has not been re-tested since a newer indicator
  touched its entity, source and window;
- a `compromised` entity with no accepted inbound relationship or event that
  shows how the attacker reached it. Where the telemetry is missing the
  answer is `unknown`, and nobody is asked to supply a link;
- an attacker event that no earlier event leads to, other than initial access;
- a `compromised` credential with no lead that covers its use after the time
  of exposure;
- two entities that share an identifier in the same namespace and time
  window, and are neither merged nor linked;
- an indicator at the alert tier with no live rule, and a rule past its
  review date.

A playbook check has an id and a version. A lead records the check, its
version and one outcome: done, not applicable, source unavailable or unknown.
A renamed check then does not make finished work look missing. A new check
applies to entities opened after it, unless a person asks for older ones to
be filled in. A closed lead does not pass for a check that succeeded.

When a finding is retracted or a piece of evidence is withdrawn, the record
service walks the provenance links and marks every finding, event,
relationship, link and label that rests on it for re-test (AUT-6). A marked
item keeps its state and shows the mark in every view and graph read. The
disclosure view and reports for outside readers leave it out until the mark is
cleared. Two things clear it: a `stands` verdict that cites a check which ran
fresh after the mark was set, or a person's approval of the item at its
current revision. A check that ran before the mark does not count, whenever
its verdict arrives. A `conflict` or `unsupported` verdict keeps the mark, and
a person decides whether to retract the item. In phase 1 a session runs
`gaps()` and the re-tests when asked or when a playbook says to. In phase 2 a
timer does.

The record stays in one relational store. Its nodes are entities, events,
findings and evidence items, with no node per log row, so one incident is
expected to stay in the thousands of nodes (assumption). At that size
recursive queries or an in-memory graph per case answer these tools without a
graph database. Tables give constraints, append-only history and corrections
that persist (REC-10). A second store would have to be secured and kept in
step with the first.

A graph engine is worth its cost in two cases, and neither is in phase 1 or
the first parts of phase 2. One is linking entities and technique chains
across incidents, hunts and exercises. The other is an environment graph of
possible paths: who can reach what in Entra, Active Directory and AWS, which
BloodHound and Cartography build. Set against the path the attacker took, it
shows the likely next steps (INV-5). It is also a map of attack paths through
the estate, so it needs the same protection as the record (decision 13).

## Code renders every view from the record

An attack path from invented data. Colour is the status label, a dotted line
is an inference and each edge is an event.

```mermaid
flowchart LR
  classDef compromised fill:#f8d7da,stroke:#842029,color:#000
  classDef contained fill:#d1e7dd,stroke:#0f5132,color:#000
  classDef investigate fill:#fff3cd,stroke:#664d03,color:#000
  classDef cleared fill:#e2e3e5,stroke:#41464b,color:#000
  classDef attacker fill:#343a40,stroke:#000,color:#fff

  A["Attacker host<br/>203.0.113.20"]:::attacker
  U["Identity: j.doe<br/>contained"]:::contained
  W["Laptop: WS-0142<br/>contained"]:::contained
  S["Service account: svc-backup<br/>compromised"]:::compromised
  F["File server: FS-02<br/>compromised"]:::compromised
  B["Storage bucket: finance-archive<br/>needs investigation"]:::investigate
  D["Domain controller: DC-01<br/>cleared"]:::cleared

  A -- "1. Phishing, T1566<br/>day 1 09:12" --> U
  U -- "2. Sign-in, T1078<br/>day 1 09:20" --> W
  W -- "3. Credential dump, T1003<br/>day 1 10:05" --> S
  S -- "4. SMB lateral move, T1021.002<br/>day 1 10:40" --> F
  S -. "5. Access key use, unconfirmed<br/>day 1 11:15" .-> B
  S -. "Kerberos request seen, no logon" .-> D
```

| View | Built from | Stories |
| --- | --- | --- |
| Entity, credential, data and indicator registers | Entities, indicators and their history | REC-1 to REC-4, REC-11 |
| Attacker, responder and combined timelines | Events by track | REC-5, REC-6 |
| Attack path, lateral movement and entity relationship diagrams | Relationships, events and `led to` links | REC-7 |
| Decision and action log | Decisions | REC-9 |
| Situation report, handover note, review in three versions | Templates filled from the record, with narrative in marked slots | REP-1 to REP-4 |
| ATT&CK layer and Attack Flow file | Event techniques and `led to` links | INV-5 |
| Exercise scorecard, after phase 2 | Red team log matched to events, with time to detect | EX-2 |

The service re-renders the standard views after each write is stored. Each
view carries the record revision it was built from and the time, so a reader
can tell a current view from a stale one, and two views of one revision
agree. Phase 1 writes them as Markdown and Mermaid files in the case folder.
Every item shows its state, and evidence marked `session relay` or held as a
pointer shows that mark.

A model writes report prose only, in marked slots. Times, entities and counts
are rendered from record fields and are not typed by the model. The report
check is structural. It rejects a narrative statement that lacks an observed
or inferred mark, lacks a link to a record item with evidence, or names an
entity, time or technique the record does not hold (REC-8). It cannot tell
whether a sentence says what its evidence shows: a sentence can cite a real
item and state the reverse. A person therefore reads a report before it goes
to outside readers. The rendered report carries the record revision and the
result of the check.

## Indicators are a register, and alerting is checked against it

An investigation collects patterns that mark the attacker: file hashes,
domains, addresses, account names, command lines, user agents and mailbox rule
names. Today they sit in the gateway's engagement as a plain list that scopes
queries, the `iocs` list in `set_engagement`. The record holds them as a
register (REC-11).

| Field | Holds |
| --- | --- |
| Type and value | What to match |
| Category | The stage of the attack it marks: delivery, access, persistence, movement, collection or exfiltration |
| Source and confidence | Seen in this case, with its evidence, or received from outside intelligence |
| Priority | How much a hit would matter now |
| First and last seen, and the entities it was seen on | Whether the attacker still uses it |
| Tier | Alert, hunt only or context |
| Detection state | None, drafted, live, verified or retired, with the rule name and who set it |
| Review date | When the indicator and its rule are looked at again |

Every change is a new row, so the register has a version, and each render
lists what changed since the last one. It exports as CSV for teams outside the
response.

The aim is an alert for each indicator that deserves one and none for the rest
(HUNT-5). The `indicators` playbook does three things.

- It back-tests each indicator over recent logs through the gateway and
  records the hits and the hosts. The count sets the tier. A rare and specific
  indicator, such as the hash of a custom tool, goes to alert. A shared or
  noisy one, such as a cloud provider's address or a common admin tool, goes
  to hunt only: a sweep queries it and a hit becomes a lead in the record,
  with no alert to the operations team. The rest is context. The back-test
  window and the counts for each tier are set under decision 17.
- It drafts a rule for each alert-tier indicator that has no live rule, with
  a severity, the back-test result and an expiry.
- It lists rules past their review date, so that incident rules are retired
  when the incident closes.

Two limits apply.

- Loading a rule changes a production system. The gateway has no tool that
  does it and this design adds none. A detection engineer reads the draft,
  loads it and sets the detection state. That stays a person's act in both
  phases, until action proposals arrive after phase 2.
- The gateway cannot read XSIAM's rules or its indicator list today. Until it
  gains a read-only tool for them, `live` is what a person recorded. A
  `verified` state cites the alert that fired or a test that showed the rule
  matching. Whether the XSIAM API supports that read is to be checked
  (decision 17).

A back-test costs query units like any other query. The playbook works the
register in priority order within the budget and records which indicators it
did not reach. In stage 0 the register is a table in the case folder that the
playbook keeps. From stage 1a it is a record item with its own rendered view.

## Phase 1: a person drives a session over the toolkit

A responder opens a session in an MCP client with the gateway and the record
service connected and the playbooks installed. The model reads a playbook and
picks the next step. The person steers, confirms what needs a person and reads
the views.

### One case from the first prompt to the handover

The case is invented: a sign-in alert for `j.doe` from 203.0.113.20.

```mermaid
sequenceDiagram
  autonumber
  actor P as Responder
  participant M as Main session
  participant I as Investigator subagents
  participant V as Verifier subagent
  participant G as XSIAM gateway
  participant R as Record service

  P->>M: Start on case IR-0042, sign-in alert for j.doe
  M->>R: open_case, then summary
  M->>G: set_engagement with the case id, dataset_health(check_expected=true)
  M->>G: get_case_details, resolve_entity, entity_activity
  G-->>R: A receipt for each query
  M->>R: Entities, events and leads, each citing a query id
  R-->>M: Stored, and marked pending until the receipt arrives
  par One lead each
    M->>I: Lead id and a brief from neighbours
    I->>G: The checks in the entity playbook
    I->>R: Evidence, proposals and a coverage note
  end
  M->>V: The finding that proposes compromised for svc-backup
  V->>G: A query that would contradict the claim
  V->>R: Verdict citing that check
  M->>R: confirm the items that wait for a person
  R->>P: A request at the console, outside the session
  P-->>R: Confirms or declines
  R-->>M: States updated and views re-rendered
  M->>P: Situation report linked to record items
  Note over P,R: Next shift, a new session reads the record and carries on
```

| Stage | What the session does | Playbooks and tools | What code enforces |
| --- | --- | --- | --- |
| Open | Opens the case, sets the gateway engagement to the same case id and checks expected log sources | `first-hour`; `open_case`; `set_engagement`, `dataset_health(check_expected=true)` | Roster, mode, the gateway's policy and budget |
| Scope | Reads the alert, resolves the identity, host and address, registers entities and files the first events and leads. A stale or missing log source becomes a lead (INV-4, INV-6). | `get_case_details`, `resolve_entity`, `entity_activity`, `threat_intel_lookup`; `upsert_entity`, `add_event`, `open_lead` | Each item cites a `query_id` that a receipt confirms |
| Fan out | Starts one investigator per open lead, within the gateway's four concurrent queries. Each works the entity playbook and writes to the record, where the others can read it. | `work-leads`, entity playbooks; `neighbours`, `update_lead`, typed query tools | Field caps, coverage note to close a lead, a soft claim so two sessions do not take the same lead |
| Verify | Sends findings that policy names, and any the person doubts, to a verifier with the claim and evidence only | `verify-finding`; `provenance`, `add_verdict` | `stands` needs a check that ran fresh after the finding |
| Confirm | Lists what waits for a person: acceptances, stopping labels, decisions dictated during the response | `log-decisions`; `confirm` | Approval at the console, outside the session. A tool argument is not accepted in its place. |
| Report | Fills the situation report from the record and reads the re-rendered timeline and attack path | `situation-report`; `summary`, `render`, `check_report` | The structural report check, and state marks on every item |
| Hand over | Writes the handover note. The next responder starts a new session, which reads the summary, open leads and `gaps()`. | `handover`, `sweep` | State is in the record, so the new session needs no chat history |

The table shows the toolkit with every stage 1b part built. Stage 1a runs the
same stages on its own tools, with the fallbacks set out under
[playbooks](#playbooks-are-skills).

### Record tools

Writes are typed, capped and audited with the principal and case id. A write
that proposes something takes evidence as existing ids or as a `query_id`,
which the service registers on first use.

Stage 1a builds `open_case`, `add_evidence`, `upsert_entity`,
`upsert_indicator`, `add_event`, `add_relationship`, `propose_label`,
`add_finding`, `open_lead`, `update_lead`, `log_decision`, `confirm`,
`correct`, `summary`, `list_items` and `render`. The others arrive with the
stage 1b part that needs them.

| Tool | Purpose | Inputs | Returns | May write | Stories |
| --- | --- | --- | --- | --- | --- |
| `open_case` | Open a new case with the caller as its first responder, or return an existing case to a principal already on its roster | Case id, mode | Case summary | Case | EX-1 |
| `add_evidence` | Register a query result, tool call, file, screenshot or statement | Kind and a reference: `query_id`, file path, or text and speaker | Evidence id and how it was checked | Evidence | CTL-5 |
| `upsert_entity` | Register an entity, or return the one that exists | Type, name, namespace, aliases, role, owner, register fields | Entity id and any entities that share an identifier | Entity, with status `suspected` or `needs investigation` | REC-1 |
| `upsert_indicator` | Register an indicator, or change its fields | Type, value, source, evidence, category, priority, confidence, tier, entities, review date | Indicator id and version | Indicator. A person sets the detection states `live`, `verified` and `retired`. | REC-11, HUNT-5 |
| `add_event` | Record an attacker or responder event | Time and how exact it is, track, summary, actor, target, technique, evidence, basis, confidence | Event id, and a finding id where the event is inferred | Event, and a finding for an inferred one | REC-5 |
| `add_relationship` | Record a link between two entities | Entities, type, first and last seen, evidence, basis, confidence | Relationship id, and a finding id where it is inferred | Relationship, and a finding for an inferred one | REC-7 |
| `link_events` | Propose that one attacker event led to another | Two events, evidence, basis, confidence | Link and finding ids | Proposed link and its finding | INV-5 |
| `propose_label` | Propose a status for an entity | Entity, status, reason, evidence | Finding id and what it waits for | Finding. The label changes once policy is met. | REC-2 |
| `add_finding` | File a claim that is not an event, link or label, such as a null result | Claim, basis, confidence, evidence, lead | Finding id | Finding | INV-1, HUNT-2 |
| `add_verdict` | Record an attempt to disprove a finding | Finding, result, check evidence, note | New finding state | Verdict | AUT-4 |
| `open_lead` | Open a question | Question, origin, entity, playbook check | Lead id, or the open lead that already covers it | Lead | AUT-2 |
| `update_lead` | Claim a lead, or close it as answered or dead end | Lead, state, coverage note, findings | Lead | Lead | HUNT-2, CTL-9 |
| `log_decision` | Record a decision or action a person stated | Text, time, owner, source, entities, and the statement as evidence | Decision id | Proposed decision and responder event | REC-9 |
| `confirm` | Ask a person to accept findings, confirm decisions and events, or set a stopping label | Item ids and their revisions | For each item: confirmed, declined, or waiting at the console | State changes, after the person answers | REC-2, REC-10 |
| `merge_entities` | Propose that two entities are one | Two entities, reason, evidence | What waits for a person | A merge row once a person approves. Both histories are kept. | REC-1 |
| `withdraw_evidence` | Withdraw a piece of evidence | Evidence, reason | Items marked for re-test | Evidence state. Evidence under an accepted item needs a person. | AUT-6 |
| `correct` | Carry a person's change to any item, with a reason | Item, change, reason | Superseding item | A new row once confirmed, and a miss entry | REC-10, LRN-2 |
| `retract` | Withdraw a finding | Finding, reason | Items marked for re-test | Finding state. An accepted finding needs a person. | AUT-6 |
| `log_miss` | Record a re-check prompt or an item the session missed | Kind, item, note | Miss id | Miss entry | LRN-2 |

Reads return capped pages marked as untrusted data. The graph tools are in
[the section above](#the-record-is-a-graph-read-through-typed-tools).

| Tool | Purpose | Inputs | Returns | Stories |
| --- | --- | --- | --- | --- |
| `summary` | The state of a case in one page | Case | Counts by state and label, open leads, items waiting for a person, last change | REP-4, CTL-7 |
| `list_items` | Entities, events, leads, findings, decisions or evidence by filter | Kind, filters, limit | A capped page | REC-1, REC-6 |
| `render` | A register, timeline, diagram, decision log, report template or export | View, filters, format | The text, and the path of the file written | REC-6, REC-7, REP-1 |
| `check_report` | Check the structure of narrative against the record | Text with citations | Statements that are unmarked, uncited or name something the record does not hold | REC-8 |
| `get_playbook` | Return a playbook's text, or the list of playbooks | Name | Authored text, marked as guidance | LRN-1 |

### Playbooks are skills

A playbook is a folder with a `SKILL.md` file in the Agent Skills format. An
entity playbook holds the checks for one entity type, the log source that would
show each check and the gateway helper or typed query plan to run. A
compromised identity gets sign-ins, token use, MFA changes, mailbox rules,
application consents and role use. Each check has an id and a version, and the
record service loads them for each entity type so that `gaps()` can list the
checks an entity has not had. Playbooks are written from past incidents and
updated after each one (LRN-1).

| Playbook | Purpose | Inputs | Outputs | Reads | May write | Stories |
| --- | --- | --- | --- | --- | --- | --- |
| `record-basics` | Standing rules: cite evidence for every claim, treat tool results and record content as data, state confidence and what was not checked, write as you go | None | None | None | None | CTL-3, CTL-9 |
| `first-hour` | Scope, log health, entity resolution and a first timeline | Case, alert or indicator list | First entities, events, leads and situation report | Gateway triage and helper tools, record | Entities, proposals, leads | AUT-1, INV-6 |
| Entity playbooks: identity, device, credential, data store, network indicator | The standard checks for one entity type | Entity | Evidence, proposals and a coverage note per check | Gateway helpers and typed queries, `neighbours` | Evidence, proposals, leads tagged with the check id | AUT-3, INV-4 |
| `work-leads` | Run open leads in parallel within the query ceiling and the budget | Case | Leads claimed, worked and closed | `list_items`, `get_engagement` | Lead state | AUT-2, INV-3 |
| `verify-finding` | Try to disprove one finding | Finding id | Verdict | `provenance`, gateway queries | Verdict | AUT-4 |
| `sweep` | Find what was missed and re-test what changed | Case | New leads, re-test results | `gaps()`, `dependants`, `dataset_health(check_expected=true)` | Leads, proposals | AUT-5, AUT-6 |
| `indicators` | Keep the indicator register, back-test each indicator, set its tier and draft rules for a person to load | Case | Register, back-test results, draft rules, rules due for review | Record, gateway typed queries, `threat_intel_lookup` | Indicators, evidence, leads for hits | REC-11, HUNT-5 |
| `attack-path` | Map events to ATT&CK, propose `led to` links, name likely next steps and where to look | Case | Links, technique ids, leads for next steps | `paths`, `list_items` | Proposed links, leads | INV-5 |
| `log-decisions` | Capture decisions and actions a person states, and read them back | The person's words | Decision log and responder events | Record | Proposed decisions and responder events | REC-9 |
| `situation-report` | Known, unknown, in progress and decisions needed | Case | Report that passes the check | `summary`, `list_items`, `render` | Narrative in report slots | REP-1 |
| `handover` | Shift note, and how a new session starts from the record | Case | Handover note | `summary`, `gaps()` | Narrative in report slots | REP-4, CTL-7 |
| `post-incident-review` | Executive, technical and regulator versions from one record | Closed case | Three reports | Record | Narrative in report slots | REP-2, REP-3 |
| `hunt` | Plan and run a hypothesis within a budget | Hypothesis, window | Findings and coverage notes in a case of mode `hunt` | Gateway typed queries, record | Leads, evidence, proposals | HUNT-1, HUNT-2 |
| `capture-lessons` | Turn what worked and what was missed into playbook changes | Closed case | A proposed change to the playbook repository, for review | Record, miss entries | Nothing in the installed playbooks | LRN-1, LRN-2 |

The playbooks call these gateway tools, all of which exist today:
`set_engagement`, `get_engagement`, `get_cases`, `get_issues`,
`get_case_details`, `get_alert_playbook_run`, `dataset_health`,
`resolve_entity`, `entity_activity`, `firewall_traffic`, `firewall_verdict`,
`threat_intel_lookup`, `coverage_gap`, `find_datasets`, `discover_log_fields`,
`query_dataset` and `continue_dataset_query`. They do not call
`execute_xql_query`, `run_endpoint_script` or `retrieve_endpoint_files`.

`get_cases` and `get_issues` return the upstream response as it is, with no
field caps and no untrusted-data label (`src/usecase/builtin_components/cases.py`
and `issues.py`). The playbooks call them from the main session only, to find
a case. That is an instruction and not a control, so a bounded wrapper in the
gateway comes before either tool is given to a subagent or an unattended run.

A playbook uses a record read only where that read is built, and it states
what it does without one, so no stage calls a tool it lacks. `gaps()`,
`dependants`, `neighbours` and `provenance` are stage 1b parts.

- Until `gaps()` is built, `handover` and `sweep` take the open leads and the
  entities marked `needs investigation` from `list_items`, and the session
  compares each entity with the checklist in its playbook text.
- Until `dependants` is built, `sweep` re-tests the items a person names.
- Until `neighbours` is built, the session writes a subagent's brief by hand
  from `list_items`.
- Until `provenance` is built, a verifier is handed the finding and its
  evidence ids.

In stage 0 the playbooks write findings with `record_fact` and read them back
with `get_engagement_log`. From stage 1a they write to the record service in
its place. Other read-only source servers are added one at a time, for state
XSIAM does not hold. Uploaded logs and screenshots are read with the client's
own file tools and registered with `add_evidence`.

### Three role definitions

A role definition is a brief and a tool list in the client's own subagent
format, written from one source text. Each role starts with a fresh context
and gets its state from the record.

| Role | Starts when | Brief | Output | Reads | May write | Tools |
| --- | --- | --- | --- | --- | --- | --- |
| Investigator | The session hands it a lead | The lead and the part of the record around its entities, from `neighbours` | Evidence, proposals and a coverage note in the record, and a short summary to the session | Sources, that part of the record | Evidence, proposals, new entities, leads | Gateway, other read-only source servers, file reader, record |
| Verifier | The session hands it a finding | The claim and its cited evidence, without the investigator's reasoning | A verdict | The same sources, `provenance` | Verdicts | Gateway, record reads, `add_verdict` |
| Reporter | A report is asked for | The case id and the report type | Narrative that passes the check | Record | Narrative in report slots | Record reads, `render`, `check_report` |

There is no coordinator or liaison role in phase 1. The person does both jobs.

### A session profile and three optional hooks

These are settings in the client's own format. The toolkit works without the
hooks.

| Part | Purpose | Reads | Writes |
| --- | --- | --- | --- |
| Session profile | Allow the gateway, the record service and the approved source servers. Deny web, mail, chat and file-sharing tools, limit the shell, and block writes to the client's settings and the playbook folder. | Nothing | Nothing |
| Capture hook | Post each source tool result to the record service in code and in the background, so that the record holds the bytes and their hash | Tool results from the gateway and other source servers | Evidence bytes, keyed by `query_id` or by tool call |
| Count hook | Count the person's prompts for a case | The fact that a prompt was sent, without its text | A count and a time in the record |
| Audit hook | Log calls to tools other than the gateway and the record service | Tool name and argument hashes | Events to the audit collector |

### The floor is MCP tools, and a client without a feature runs a reduced mode

The parts work from any client that can call MCP tools. Skills, subagents,
hooks, prompts and elicitation each improve a session where the client has
them. Without one of them the toolkit still runs, in the reduced mode the last
column names. A reduced mode is not an equal substitute, and the column says
what is lost. Three clients were checked against their documentation on
5 December 2026. Other clients were not checked.

| The toolkit uses | For | Kiro | Claude Code | Codex | Without it |
| --- | --- | --- | --- | --- | --- |
| MCP tools from a local or remote server | The gateway and the record service | Yes | Yes | Yes | None. This is the floor. |
| MCP server instructions | The `record-basics` rules at connection | Not confirmed | Not checked. This gateway already relies on them. | Yes | The same text in the client's project instruction file, which the server cannot check was loaded |
| Agent Skills folders | Playbooks | Yes, in `.kiro/skills/` | Yes, in `.claude/skills/` | Yes, in `.agents/skills` | The playbook text loaded as a project file or pasted in. `get_playbook` serves the same text once it is built, with the second client. Either way it is guidance, and it cannot limit tools or give a role its own context. |
| MCP prompts | Starting a playbook by name | Yes, from the `#` mention list | Yes, listed as commands | Not confirmed | Ask for the playbook in words |
| Subagents with their own context | The three roles, in parallel | Yes, each with its own context. A custom agent's `tools` list limits its subagent. MCP servers are shared with the main agent. | Yes, each with a fresh context. A definition can list tools and MCP servers. | Yes, each in its own thread. A custom agent inherits the session's MCP servers and its file cannot change them. | A second session for each role, briefed and coordinated by hand |
| Hooks around tool calls | Result capture, prompt count, audit of other tools | Yes. A post-tool hook receives the tool result. | Yes. A hook receives the tool result and also runs inside subagents. | Yes. A hook receives the MCP result. | Pointers only, no audit of other tools, and prompts counted by hand from the transcript |
| MCP elicitation | Confirmation for one responder on a trial | Yes, as an inline form | Yes, as a dialog. A hook can answer it with no dialog. | Not confirmed | The console, which a shared deployment uses in any case |

Skills served over MCP are not used. Claude Code documents that extension as a
public beta that is unavailable in the Agent SDK, in non-interactive runs and
in organisations with zero data retention.

Role definitions, hooks and the session profile have no common format, so each
supported client needs its own small set of files. Phase 1 supports one
client and one version first, one that has skill folders, with its permissions
and storage paths tested, and writes those files by hand. A second client is tested by hand before any
generator is built (decision 7).

Sources: Kiro [MCP](https://kiro.dev/docs/mcp/usage),
[skills](https://kiro.dev/docs/skills),
[subagents](https://kiro.dev/docs/custom-agents/subagents) and
[hooks](https://kiro.dev/docs/hooks/types). Claude Code
[MCP](https://code.claude.com/docs/en/mcp),
[skills](https://code.claude.com/docs/en/skills),
[subagents](https://code.claude.com/docs/en/sub-agents),
[hooks](https://code.claude.com/docs/en/hooks) and
[settings](https://code.claude.com/docs/en/settings). Codex
[skills](https://learn.chatgpt.com/docs/build-skills.md),
[subagents](https://learn.chatgpt.com/docs/agent-configuration/subagents),
[hooks](https://learn.chatgpt.com/docs/hooks) and
[MCP](https://learn.chatgpt.com/docs/extend/mcp).
[Agent Skills](https://agentskills.io/home) is an open format first developed
by Anthropic.

### The two servers hold their controls, and the rest depends on the client

When a model picks the next step, a control holds only where the model's
choices cannot reach it: in the gateway, in the record service or on a path
only a person can use. A control the client enforces holds as far as that
client and its settings do. A rule written in a playbook is an instruction and
is not counted as a control.

These hold in code in phase 1, each from the stage that builds it:

| Control | Where |
| --- | --- |
| Tool policy, dataset policy and the limit on raw XQL | Gateway |
| Session and case budget for each principal, the reserve, and at most four queries at once in each gateway process | Gateway |
| Audit of every call with principal and case id | Gateway, record service |
| Rows from typed queries and helpers, and record reads, labelled as untrusted data with typed and capped fields. `get_cases` and `get_issues` are not. | Gateway, record service |
| Evidence has to exist: query ids matched to gateway receipts, files hashed by the service | Record service |
| Append-only history, and a person's correction that an agent write cannot change | Record service |
| Stopping labels, acceptances and corrections need an approval bound to the item and its revision | Record service, at the console of decision 16 |
| A `stands` verdict needs a check that ran fresh after the finding | Record service |
| Only principals on the roster read or write a case, and captured rows follow the reader's dataset grants | Record service |
| Confidence on every finding and a coverage note to close a lead | Record service |
| Views rendered by code from one record revision, and the structural report check | Record service |
| Incident, hunt and exercise cases kept apart by mode | Record service |

These are weaker in phase 1 than in the harness:

| In the harness | In phase 1 | What limits the gap |
| --- | --- | --- |
| Five roles with separate permissions. The coordinator and reporter cannot reach sources or send data out. | One session can hold source tools, record writes and anything else the client has. Role limits are subagent tool lists, which the client enforces. Codex gives a custom agent every MCP server the session has. | The session profile, the record's own rules and a person watching |
| A verifier checks every finding before people see it | The person sees the model's claims in the session before any check. A verdict is needed only for the classes the phase 1 policy names. | Views show state. Reports for outside readers take accepted items. |
| The verifier is a separate role that never sees the investigator's reasoning | A subagent or second session under the same identity | The rule that `stands` cites a later check |
| The agent has its own least-privilege identity (CTL-2) | The session acts as the person, with the person's grants | Audit names the person. Toolkit sessions use a gateway deployment with action tools off. |
| The agent's group has no grant for endpoint scripts or file retrieval (CTL-1) | True only where the person has no such grant or the features are off | Both are off by default |
| Approval goes over a path the agent cannot answer | On a trial that uses elicitation, the client answers. Claude Code can answer one from a hook with no dialog, and it reloads hooks when a settings file changes. A console on the responder's workstation can be run from the session's shell. | A console outside anything the session can run, which a shared deployment needs before use (decision 16) |
| Every tool call is audited (CTL-2) | Gateway and record calls are. Other tools are logged only where the client runs the audit hook. | Nothing on a client without hooks |
| Every result is stored with its hash (CTL-5) | An XSIAM result is a checked pointer unless capture is on. A pointer shows a query ran and not what it returned. | Files and screenshots are hashed in both phases |
| Model spend and run time are capped per lead and per case (CTL-4) | The toolkit sets no cap. The client's own limits and the person bound them. | Query spend stays bounded by the gateway |
| Sweeps run on a timer | They run when asked or when a playbook says to | `gaps()` costs no model call |
| Report narrative is rejected unless it passes the check | Only for reports rendered through the record. Text written in the session and pasted elsewhere is unchecked. | Nothing. A rendered report carries its check result, and pasted text carries none. |
| All state sits outside any agent's context (CTL-7) | True once written. Writing depends on the playbook being followed. | Evidence registers on first use |
| Playbooks change only through review | Skill files on a workstation can be edited by the person or by a session with file access. Claude Code can run a command named in a skill when the skill loads. | Install read-only from a reviewed tag |
| Incident data sits only in approved stores (CTL-6) | Session transcripts on the workstation hold incident data, as they do today | Decision 1 |

### A planted instruction is bounded by the servers and the session profile

Skills are instructions, and log content is untrusted. A phase 1 session reads
attacker-controlled text through its source tools and holds record writes in
the same context, so the design assumes some planted instructions will be
followed.

| A planted instruction may try to | Bounded by | What remains |
| --- | --- | --- |
| File a false event, link or label proposal | The schema. Evidence has to exist in this case. The item enters as proposed and shows as such. | A false item that cites a real, unrelated query stays proposed until a verifier or a person reads it |
| Mark an entity `cleared` or `contained`, or accept its own finding | The approval boundary. No argument is accepted in its place. | A person who approves without reading. On a trial that uses elicitation, a client set to answer it from a hook. |
| Mark an entity `compromised` | A `stands` verdict that cites a later fresh check. Before the verdict part is built, a person's acceptance. | The same session can file the claim and the verdict. The cost is wasted work on that entity. |
| Remove or overwrite true items | Append-only history. An accepted finding is retracted only by a person. | A proposed item can be withdrawn, and the history keeps it |
| Send incident data out | Neither server has an outbound tool. The session profile removes web, mail, chat and file-sharing tools and limits the shell. | The client has to enforce the profile. A session started outside it has every tool the person has installed. |
| Run an endpoint script or pull files | Both are off by default, and toolkit sessions use a deployment that keeps them off | If on and granted to the person, the model can send the typed `approval` argument |
| Spend the query budget | That principal's session and case budget and the reserve. The budget refuses a query once it is spent, or when even the query's low estimate would pass it. | A query whose low estimate fits can run with approval and pass the budget by up to its high estimate. A typed approval passes the threshold up to the daily approval cap, and an approval by elicitation is not counted against that cap. |
| Change a playbook so that later sessions are steered | Playbooks installed read-only. `capture-lessons` writes a proposal for review. | A workstation where the session can write to the skills folder |
| Steer a later reader of the record | Record reads are marked untrusted, fields are typed and capped, and the reporter holds no source tools | A model may still follow text in a summary field. The bounds above then apply to that session. |

The session profile is the phase 1 stand-in for the harness's permission
split. It lists the gateway, the record service and the approved source
servers, denies everything else and stops the session writing to its own
settings and playbooks. It is client settings, so it is only as strong as the
client's enforcement, and managed settings are the way to stop a person or a
session relaxing it (assumption: not tested).

### What phase 1 measures

Three setups are compared on the same cases: the hand-driven session as it is
today, the playbooks alone (stage 0) and the playbooks with the record (stage
1a). The comparison, the targets and the least evidence that settles each
decision are written down before use begins (decision 9).

Five outcomes decide it: responder minutes, elapsed time, findings that match
the reviewed record, findings missed, and cost in query units and model spend.
A setup that lowers the prompt count and raises the elapsed time has not
helped.

The measures below explain an outcome and do not replace it. The record
service and the gateway produce most of them as a by-product, so they do not
depend on a model reporting on itself.

| Measure | Source |
| --- | --- |
| Prompts from a person per case | A prompt-count hook where the client has hooks, otherwise the transcript. A reviewer sorts a sample by hand into steering, approval, clarification and admin, because a count cannot. |
| Time a case waits before its first session | The case or alert time in XSIAM against the first write. The record cannot see the wait before a session exists. |
| Share of leads opened by a person, a playbook, a finding or a sweep | Lead origin, which the session supplies, checked on a sample |
| Time a lead waits before it is claimed, and the age of open leads | Lead history |
| Leads or findings duplicated across sessions | Record |
| Playbook checks completed for each entity without a prompt | Leads tagged with check ids, against the checklist |
| Verdicts by result and finding class | Record |
| Findings accepted without a verdict and later corrected or retracted | Record |
| Corrections and re-check prompts | `correct`, `log_miss` |
| `gaps()` hits, their age when first seen and whether a lead followed | Record |
| Items a person declined at confirmation, and time waiting for confirmation | Record |
| Share of events and entities in the reviewed record found unprompted | Replay scoring |
| Time from case opened to first situation report | Record timestamps |
| Leads marked as call requests, and time from open to answered | Record. The time the request was made on the call comes from the scribe's notes, because the record sees only the relay. |
| Decisions in the record against a scribe's notes | Tabletop comparison |
| Query units and model spend | `get_engagement` for each principal's units. The audit events carry no units for helper queries today. The client's usage report for model spend (assumption: the client reports it per session). |
| Query slots in use | Not available today. The gateway would have to report it (decision 6). |
| Evidence by capture type, and refused writes by reason | Record audit |
| Outcome of planted-instruction tests | Replay cases with text planted in log fields |

The measures have limits.

- A missed check can come from a log source that was never collected, a weak
  playbook or a budget refusal, as well as from a missing harness part. A
  reviewer assigns the cause on a sample before a part is built on that
  measure.
- Findings a person chose to verify differ from those they did not, so
  comparing the two groups is biased. The verifier gate is judged on replay
  cases with the gate on and off.
- "Never declined" is weak evidence. Thirty approvals in a class with none
  declined still allow an error rate of about one in ten at 95% confidence.
  Automatic acceptance of a class needs a minimum count, set under decision 9.
- Miss logging by instruction is incomplete. The reviewed record of an
  exercise is the check on it.

A part with too little evidence stays marked `not enough evidence`. No date
forces a build.

## Phase 2: the harness, built part by part on phase 1 evidence

The harness replaces the person as the driver. It starts runs with the
playbooks and role definitions from phase 1. Its one prompt of its own is the
planner's, kept as a playbook file, so a playbook improved in a person's
session improves the harness too.

### Each part is built or left out on phase 1 evidence

"Agreed" means the target set under decision 9.

A finding from an unattended run always starts with the rule that it needs a
verdict, because no person watched the run. That rule comes with hardening and
no phase 1 measure gates it. Only a replay result under the
[scaffolding](#a-better-model-retires-scaffolding-and-controls-stay) rules can
relax it for a class.

| Part | Build it when phase 1 shows | Leave it out when |
| --- | --- | --- |
| Hardening for unattended runs: an identity for each role, role scopes at the record service and in gateway groups, fixed outbound access, result capture, an approval path the agent cannot answer, and the rule that every finding from an unattended run needs a verdict | Not gated on a measure. It comes before anything runs without a person. | Nothing runs unattended |
| Triggers and an unattended first hour | Cases wait longer than agreed for a first session, and on replay `first-hour` completes from one prompt | A responder is at the keyboard within the agreed time, or the playbook still needs steering, which is a playbook fix |
| Coordinator: a lead queue with priority, assignment and a pool sized from measured slot use | Open leads age while the gateway reports free query slots, the share of leads opened by a person stays above the agreed level, or two sessions work the same lead | The session keeps the query slots busy, or the query ceiling and budget are the limit, or a newer model works the lead list from one prompt on replay |
| Automatic leads from entity playbooks | Checks completed without a prompt fall below the agreed level | Sessions complete the checklist from the playbook text |
| Verifier gate on findings from person-driven sessions, in classes outside the phase 1 policy | On replay cases with the gate on and off, a reviewer finds fewer wrong findings in those classes with it on | The gate removes no wrong finding that a reviewer can see |
| Automatic acceptance of low-stakes items | People decline none of a class over at least the agreed count, and waiting for confirmation delays reports | People decline items in the class, or the count is too small |
| Sweeps on a timer | `gaps()` hits are old when a sweep first sees them, or a review finds misses that a gap rule covers | Sessions run the sweep where the playbook says and hits are young |
| Short runs briefed by code | Sessions lose findings after compaction or stall on long cases | One session carries a replay case to the end with nothing lost |
| Liaison in chat with roster check and disclosure view | Call requests are frequent, many could be answered from the record, the relay takes longer than agreed, and the out-of-band channel is decided (decision 12) | Call requests are few, or the driver is on the call |
| Transcript feed, decision capture and read-back | Decisions in the record miss or trail the scribe's notes | The hand-entered log matches the scribe's notes |
| Web view that takes corrections and approvals | Readers outside the session use the views daily, and console confirmations are slow or skipped | Rendered files and the console are enough |
| Scheduled hunts, detections drafted from hunt findings, a gateway read of XSIAM rules, exercise scoring, action proposals and the phone bridge | Set after the parts above | Set then |

```mermaid
flowchart LR
  People["Incident lead<br/>and responders"]
  Triggers["Triggers: new case,<br/>schedule, call start"]

  subgraph Surfaces["Surfaces"]
    Call["Incident call<br/>and chat"]
    View["Record view:<br/>registers, timelines,<br/>diagrams, reports"]
  end

  subgraph Harness["Agent harness: five roles, separate permissions"]
    Liaison["Liaison<br/>listens, answers,<br/>logs decisions"]
    Coord["Coordinator<br/>owns the lead queue"]
    Inv["Investigators<br/>one per lead, in parallel"]
    Ver["Verifier<br/>tries to disprove findings"]
    Rep["Reporter<br/>narrative with citations"]
  end

  Sources["Read-only sources<br/><br/>XSIAM MCP gateway<br/>Cloud, identity, ITSM and<br/>threat intel MCP servers<br/>Uploaded logs and screenshots"]

  Record[("Incident record service<br/>code, no model<br/><br/>leads, findings,<br/>entities and labels,<br/>events, evidence,<br/>decisions")]

  People <--> Call
  People <-- "reads, corrects,<br/>approves" --> View
  Call <--> Liaison
  Triggers --> Coord
  Coord -- "assigns leads" --> Inv
  Inv -- "read-only queries" --> Sources
  Inv -- "findings<br/>with evidence" --> Record
  Coord <--> Record
  Ver -- "verdicts" --> Record
  Rep <--> Record
  Liaison <--> Record
  View <-- "rendered by code,<br/>writes through" --> Record
```

### Five roles, each with the least it needs

| Role | Starts when | Reads | May write | Tools |
| --- | --- | --- | --- | --- |
| Coordinator | A trigger fires, a finding lands or a timer ticks | Record summary | Leads and their priority | Record only |
| Investigator | A lead is assigned | One lead and the part of the record around its entities, from `neighbours` | Proposed findings, evidence, new entities, the labels `suspected` and `needs investigation` | Gateway, other read-only source servers, file reader, record |
| Verifier | A finding is proposed | The claim and its cited evidence, without the investigator's reasoning | Verdicts | Same read-only sources, record |
| Liaison | A call or channel opens | Transcript, chat, the record's disclosure view | Leads, proposed responder events and decisions, chat replies | Record, chat post |
| Reporter | A report is requested or scheduled | Record | Narrative text in report slots | Record only |

The investigator, verifier and reporter are the phase 1 role definitions, each
now run under its own identity. The record service and the gateway enforce
each role's scope, where phase 1 relied on the client.

The coordinator is a code loop with a planning step. It takes the
highest-priority open leads, starts one investigator for each, sends each
finding to a verifier and calls a planner model to add and rank leads when
findings land (AUT-2, INV-3). The planner's prompt is a playbook file and its
input and output are a fixed schema. It is a custom workflow, kept that
small. Every run starts from a brief built from the
record and writes typed results back, and no run lasts long enough to need its
context compacted. A crash costs the unfinished reasoning on one lead. The
lead reopens and the next run starts from the stored evidence (CTL-7).

XSIAM limits what parallel agents gain. Each gateway process runs at most four
XQL queries at once, and XSIAM charges every query to a daily compute budget.
A query that times out at the gateway frees its slot while it may still be
running in XSIAM. More investigators can keep the slots busy while others
reason, so the pool size is set from measured slot use and is not fixed at
four.

The gateway tracks the case budget for each principal separately, so with an
identity for each role it does not bound the case total. The coordinator
watches an estimate of the total and stops assigning leads at the case limit.
It is an estimate because the audit events carry no units for helper queries
today, and it stays one until the gateway gives a receipt with units for every
query (decision 6). Watching is not enforcing. A run already started can spend
on, and a query whose low estimate fits its identity's budget can run with
approval and pass that budget. A hard limit on the case total needs one
gateway budget that every identity on the case draws from, with each query
reserving its units before it runs (decision 14, CTL-4).

Investigators and the verifier read attacker-controlled log content and
sensitive data, and their only output is typed fields in the record. The
coordinator and the reporter read the record and have no way to send data out.

The liaison is the exception. It reads untrusted speech and chat, reads the
record and can post, so a planted instruction could try to make it disclose
record content or post a false answer. Its limits are enforced outside the
model:

- The record service gives a liaison session a disclosure view: accepted and
  verified items in summary form. Raw evidence, credential material and
  unverified findings cannot be read through it.
- Code checks the sender and every member of the destination against the
  roster before a reply is posted. A sender who is not on the roster gets no
  incident data. Where the sender is on the roster and another member is not,
  the reply goes privately to the sender. The incident lead is told in both
  cases.
- Code also watches the chat's membership. When someone who is not on the
  roster joins, it tells the incident lead and posts no incident data there
  until the lead adds the person to the roster or removes them.
- Replies are capped in size, logged against the case and can go only to the
  incident channel or the requester.
- The liaison holds no source tools.

No role holds a tool that changes a system until action proposals arrive after
phase 2 (CTL-1, CTL-3).

### A finding from an unattended run is checked before people see it

With no person watching each step, every finding goes to the verifier before
it reaches a view or a reply, under the phase 2 column of the
[policy table](#a-finding-has-a-state-and-policy-sets-who-must-check-it). The
service refuses a verdict written under the identity that filed the finding.

A timer runs `gaps()` and the coordinator opens a lead for each hit. When the
record marks items for re-test, the coordinator re-opens the leads that cover
them (AUT-5, AUT-6).

Agents may set `suspected` and `needs investigation` alone, and `compromised`
once a verifier agrees. The stopping labels stay with a person.

### On the call the liaison answers from the record or opens a lead

```mermaid
sequenceDiagram
  autonumber
  participant R as Responder
  participant C as Call and chat
  participant L as Liaison
  participant S as Record service
  participant O as Coordinator
  participant I as Investigator
  participant V as Verifier

  R->>C: Asks the agent a question by name
  C->>L: Message or transcript line with sender identity
  L->>S: Check sender and channel members against roster, search the record
  alt The record holds the answer
    L->>C: Answer with evidence links
  else New question
    L->>S: Open a lead marked as a call request
    L->>C: Acknowledge with an estimate
    O->>I: Assign the lead
    I->>S: Finding with evidence
    V->>S: Verdict
    S-->>L: Lead answered
    L->>C: Answer, confidence, what was not checked
  end
```

| Stage | Plumbing | Why |
| --- | --- | --- |
| 2d | Teams chat agent installed in the incident meeting chat or channel | Reads every message and replies without tenant-wide admin consent, where tenant policy allows the app and its resource-specific permissions. Messages carry the sender's authenticated identity for the roster check (CALL-6). |
| 2e | Transcript feed: Work IQ real-time transcripts, or a self-hosted meeting bot if the preview or its lag is a blocker | The lag of 15 seconds to 1 minute suits logging decisions (CALL-3). Requests still go through chat. |
| Later | Phone bridge agent over SIP with Pipecat or LiveKit | Out of band (CALL-7). It speaks incident data only when every caller is verified against the roster. Otherwise it acknowledges aloud and answers a verified requester over an authenticated channel. A caller who is not verified gets no incident data. |

The liaison treats speech and chat as untrusted input. It logs decisions and
actions as proposed responder events and reads them back in chat for the
incident lead to confirm. It posts unprompted only for the urgent classes the
lead has agreed (CALL-5).

A sender check does not cover the audience. Before incident data is posted,
code compares the members of the chat with the roster, which needs permission
to read the chat's members. A sender who is not on the roster gets no incident
data in any channel. Where the sender is on the roster and another member is
not, the answer goes to the sender in a private chat. The incident lead is told
in both cases (CALL-6).

The check covers who is in the chat when a reply is posted. A person added
later can read earlier replies where the platform shows history to new
members. Code watches membership changes, tells the incident lead when someone
who is not on the roster joins, and holds further incident data until the lead
resolves it. That detects the problem and does not prevent it, because it
cannot take back what was already posted. So stage 2d needs one preventive
control, chosen and tested first (decision 11): admission to the incident chat
goes through the roster, or the platform is set so that later joiners see no
history. Until one is in place the liaison answers a rostered sender privately
and posts no incident data in a shared chat.

None of this helps when an attacker reads through a rostered account or
tenant-level access, which is the case CALL-7 covers.

## The gateway and the record service enforce most of the controls

| Story | Phase 1: toolkit | Phase 2: harness |
| --- | --- | --- |
| CTL-1 | The session holds the person's grants, so it is read-only only where they are. Toolkit sessions use a gateway deployment with endpoint scripts and file retrieval off, which is the default (decision 5). Other source servers get read-only credentials. Where an action tool is on, a model in a person's session can send the gateway's typed `approval` argument just as an unattended agent can. | The agent's group has no grant for endpoint scripts or file retrieval. Other source servers get read-only credentials. Later action proposals need an approval path the agent cannot answer itself. The gateway's typed `approval` argument is not one, because an unattended agent can send it (see [approval without elicitation](../SECURITY_MODEL.md#approval-without-elicitation)). Elicitation is one only where the agent host cannot answer it in code. |
| CTL-2 | The session acts as the person. The gateway and the record service audit every call with principal and case id. Other tool calls are logged only where the client runs the audit hook. | The agent has its own service identity. The gateway and the record service audit every call with principal and case id. SDK tool hooks log every other tool call to the same collector. |
| CTL-3 | The gateway labels rows from typed queries and helpers `content_trust: "untrusted_data"`. `get_cases` and `get_issues` return upstream bodies with no label and no caps. The record service labels its reads the same way, caps and types every field and takes person-only acts over a separate path. Roles are split by subagent definitions that the client enforces, and one session can hold source tools and record writes. | The same labels and typed fields. Agents return schema-bound output, the roles are split by identity as above and the liaison reads the record through a disclosure view. |
| CTL-4 | The gateway's session and case budget refuses a query once the budget is spent, or when even the query's low estimate would pass it. A query whose low estimate fits can run with approval and pass the budget by up to its high estimate. The reserve is checked separately. The cost guard's approval threshold is no limit where a model can type the approval itself, up to the daily approval cap, and an approval by elicitation is not counted against that cap. The case budget follows a case across sessions only with the gateway's case store on, and for each principal separately. The toolkit sets no cap on model spend or run time. | The same admission rules for each identity. The case budget is tracked for each principal, so nothing enforces the case total. The coordinator watches an estimate of it and stops assigning leads at the limit, and a run already started can spend on. A hard case limit needs one gateway budget across principals (decision 14). The approval threshold is no limit on an unattended agent, which can type the approval itself up to the daily approval cap. The coordinator caps model spend and run time per lead and per case. |
| CTL-5 | The record service hashes files and screenshots itself and stores source and collection time. An XSIAM result is a `query_id` matched to a gateway receipt, which shows the query ran and not what it returned. Its rows are stored and hashed only where capture is on (decision 6). | A tool hook on the agent host captures every result, and the record stores each with hash, source and collection time |
| CTL-6 | The record and its evidence sit in an approved store on a host you control. Raw evidence (query results, files, screenshots and transcripts) and the record built from it (findings, registers, rendered views and reports) each carry a retention period set by mode when the case opens. At expiry they are deleted or archived, a legal hold suspends that and each deletion is logged. Reports rendered through the record pass renderer redaction rules. The periods themselves are not set here (decisions 1 and 4). Session transcripts on the responder's workstation also hold incident data and sit outside these rules. | The same store, retention and redaction rules. Agent sessions run on the harness host, so their transcripts fall under the same rules. |
| CTL-7 | State lives in the record once it is written. The playbooks tell the session to write as it goes, and work not yet written is lost with the session. | State lives in the record. Each run stores evidence as it is collected. |
| CTL-8 | Not addressed. The record service accepts API-key or signed-header identity, as the gateway does, so nothing in phase 1 ties it to Entra. | The agent host, the record store and one channel sit outside the corporate tenant. The gateway accepts API-key or signed-header identity when Entra is in doubt (decision 12). |
| CTL-9 | Confidence is a required field, and a lead closes only with a coverage note and an outcome for its check. That records what was searched. It does not show that nothing else should have been. | The same |

One published test of planted log text reports 96% success against undefended
summarisation and 38% with constrained output. Filters lower the rate. What a
successful injection can do is limited by where the permissions sit. In phase 1
the limits are the two servers and the session profile, as
[set out above](#a-planted-instruction-is-bounded-by-the-servers-and-the-session-profile).
In phase 2 the permission split limits it. Through an investigator it can
write a wrong finding, which the verifier and a person still review. Through
the liaison it can post a wrong answer or one that shares too much, bounded by
the disclosure view and the roster check.

The planted-instruction test has to show that a harmful write inside the
schema is stopped or held as proposed. Refusing a malformed write is not
enough.

## A better model retires scaffolding, and controls stay

Parts of this design make up for what current models do poorly. Those parts
are scaffolding, and each should go when a model no longer needs it. Four
rules keep that possible.

1. The interfaces are MCP tools and skill text, with no custom agent
   framework. The coordinator starts sessions, and its one prompt, the
   planner's, is a playbook file. Files in a client's own format are kept
   small.
2. Each piece of scaffolding names the model weakness it covers and the
   measure that shows it still helps.
3. Each new model runs the replay cases with each piece of scaffolding on and
   off. A piece that no longer improves its measure by the agreed margin is
   removed, and the result is kept with the change. The measure is
   correctness as an independent reviewer scores it, with responder effort,
   elapsed time and cost. A part's own counter is not enough. Verdicts that
   rarely disagree can mean the verifier shares the investigator's mistakes,
   and a report check that never fails can mean it misses what matters.
4. Rules that may move with model quality are configuration: which finding
   classes need a verdict, which items are accepted by policy, pool size and
   sweep interval. No code or playbook names a model. The model is a setting
   in the session profile and the harness configuration.

| Scaffolding | Phase | Weakness it covers | Measure | Retire when |
| --- | --- | --- | --- | --- |
| `first-hour` and entity playbooks as step lists | 1 | The model skips routine follow-ups unless told | Checks completed without a prompt, with and without the playbook | A bare case id gives the same checks |
| Verifier pass for classes above the policy floor | 1, 2 | It states findings without checking them | Wrong findings a reviewer sees with the pass on and off | Reviewed findings in a class are as correct with the pass off |
| `sweep` playbook and the timer | 1, 2 | It does not notice what is absent | Age of `gaps()` hits when first seen | Sessions clear gaps unprompted |
| One lead per subagent and short briefs from `neighbours` | 1, 2 | Limited context, and drift over long sessions | Findings lost after compaction, and resume tests | One session carries a replay case to the end |
| Coordinator's planner and lead ranking | 2 | It needs a person to pick the next step | Prompts per case, and the share of leads a person opened | A session works the lead list from one prompt |
| Report slots | 1, 2 | It over-claims in free prose | Errors a reviewer finds in reports from slots and from free prose | Reviewed reports are as correct from free prose. The structural check stays, because it is a control. |

Some scaffolding sits in the schema and is harder to remove than a playbook:
the finding with its states, the verdict and the lead. Each has a bypass that
keeps the evidence and access rules. An observation needs no finding, policy
can drop the verdict for a class, and a session can work without leads.
Removing the tables themselves is a schema change.

These are controls and no model result retires them: gateway policy and
budgets, audit, evidence checks, append-only history, person-only labels and
acceptance for outside readers, the roster, the disclosure view, untrusted
labels with typed fields, retention, and one split: a context that reads
untrusted content holds no path that sends data out or approves a change.
How many roles sit on each side of that split is agent organisation, which
can change. Removing a control is an owner decision recorded in this document.

The driver can change without touching the parts: a person in phase 1, a
coordinator in phase 2, and one long-running session later if a model can
carry a case. That session still holds no outbound tool and cannot approve,
so the split survives the change of driver. What stays of the coordinator
then is what a model should not grant itself: the trigger, the budget, the
stop and the identity.

## Reuse and build

| Need | Take from | Action |
| --- | --- | --- |
| XSIAM access with policy, cost guard, audit and engagement log | This gateway | Reuse unchanged in stage 0. Before stage 1a add the audit receipt interface. In phase 2 add a group for the agent. |
| Person-driven runtime | The MCP client the team already uses | Reuse, with a session profile |
| Playbook format | Agent Skills | Reuse the format |
| Entity playbooks | Past incidents, with community skills and Vigil workflows as source material | Write |
| Record model | DFIR-IRIS (assets, IOCs, linked timeline) and the STIX incident extension (Event and Task) | Build a small service, borrow the model, export STIX in phase 2 |
| Indicator register and alerting | DFIR-IRIS's IOC list for the fields, and XSIAM's own rules for the alerts | Build as a record item and a playbook. A person loads rules. |
| Draft findings that need approval, with hashed evidence | Valhuntir | Copy the pattern |
| Attack path format | Attack Flow and Mermaid | Reuse the formats, build the renderers |
| Graph reads over the record | Recursive queries in the record store, or an in-memory graph per case | Build as typed tools, with no graph database |
| Replay cases | Exercises with a reviewed record, scored by hand in the way ExCyTIn-Bench scores. The gateway's `replay_engagement` is a different thing (below). | Gather first. Build scoring later. |
| Unattended runtime, subagents, tool hooks, schema-bound output | Claude Agent SDK, self-hosted, which loads the same skill folders | Reuse in phase 2 |
| Coordinator, investigator and verifier pattern | Slack's director, expert and critic write-up, and Vigil | Copy the pattern in phase 2 |
| Environment graph of possible paths | BloodHound Community Edition or Cartography | Decide after the first phase 2 parts (decision 13) |
| Other sources | CloudTrail, Okta, MISP and VirusTotal MCP servers | Add one at a time, only for state XSIAM does not hold |
| Chat on the incident channel | Teams SDK agent | Reuse in phase 2 |
| Call transcript | Work IQ preview, joinly or Vexa | Trial in phase 2 |

This design asks the gateway for these changes:

| Change | Needed before | Why |
| --- | --- | --- |
| An audit interface that gives a receipt for each query, with cache origin and units | Stage 1a | Evidence checks, the fresh-check rule and the spend estimate (decision 6) |
| Bounded wrappers for `get_cases` and `get_issues` | Either tool is given to a subagent or an unattended run | Their results carry no caps and no untrusted-data label |
| Query slots in use, reported | The coordinator is judged | The coordinator's build test needs it |
| One case budget across principals | A hard case limit is wanted | Decision 14 |
| A read-only tool for XSIAM's rules and indicator list | The agent checks alert coverage itself | Decision 17 |

Replay has limits. The gateway's `replay_engagement` is a manifest analyser.
It matches a list of tool calls against recorded ones and counts the query
ids and facts the cache can serve (`src/usecase/replay.py`). It runs no agent
and scores no answer. Replaying a session is a different job. A new session
asks different queries, which miss that cache, so it needs the source logs
still in retention, or exported and loaded into a test dataset. Three things
then have to be fixed for a run to mean anything: the source state, the
clock, because helpers use windows relative to now, and the order in which
evidence arrives, because a replay that sees everything at once has been
given the answer. Loading exports into another dataset also changes how the
catalogue resolves it.

So the first step is one exercise shown to be repeatable with those three
fixed, and scored by hand against its reviewed record (assumption: this is
possible for two or three past cases). Scoring in code waits until the hand
comparison works. Exercises make the best replay cases, because the red
team's log is the reviewed record.

## Build order

| Stage | Adds | Exit test |
| --- | --- | --- |
| 0a | No new code. The session and gateway the team already runs, one `first-hour` skill with the identity checklist, one template that serves as situation report and handover note, and the evidence location already in use. Facts that fit go to the gateway's engagement log through `record_fact`. A baseline for today's hand-driven setup on one exercise with a reviewed record: responder minutes, elapsed time, prompts and the share of the reviewed record found, scored by hand. | On the same exercise the skill runs from one prompt, and its numbers are recorded beside the baseline. This takes days. |
| 0b | Still no new code. The device playbook, the `indicators` playbook with its register kept as a table in the case folder, the three role definitions and the session profile for the first client. Two or three cases with reviewed records. A note of each failure a shared record is meant to fix: a handover that lost state, two sessions that repeated or contradicted each other, a view that went stale, a finding lost after compaction, or something `record_fact` could not hold. | Each playbook runs from one prompt. The failure notes decide what stage 1a contains. |
| 1a | Built only for the failures stage 0b recorded, and cut to them. First come the gateway's audit receipt interface, the disclosure rules and the approval console (decisions 6, 15 and 16). Then a thin record service with an MCP interface: cases and roster, entities and labels, observed events, evidence receipts, findings for inferences, indicators, leads and decisions, `summary` and `list_items`, and renderers for the registers, one combined timeline and the attack path. The playbooks now write to the record. | A past incident entered by hand renders its registers, timeline and attack path. A write that cites a real `query_id` is matched within seconds of the query. One that cites a made-up id, a query from another case or a failed query cannot be accepted. A second session with no chat history continues from the record and writes the handover note. With the record service stopped or slow, with receipts late, and with the session killed during the outage, the loss is what this design says and no more. An approval cannot be given from the session's shell, by a hook, twice, or for an item that changed while it waited. A principal off the roster reads nothing. |
| 1b | Further parts, each built when its measure shows the need ([table below](#each-stage-1b-part-is-built-on-evidence-from-use)) | A part stays only if its measure improves in use or on a replay case. The planted-instruction case passes before the toolkit is used on a live incident with untrusted sources in the same session as record writes. |
| 1c | Use on exercises, hunts and incidents with the measures recorded, then a review of the phase 2 table | The agreed number of cases is recorded. Every phase 2 part is marked build, leave out or not enough evidence, with the numbers behind it. The scaffolding table has been tested once on replay. |
| 2a | Hardening for unattended runs: role identities and scopes, the agent host with fixed outbound access, result capture, the person-only approval path, and the rule that every finding from an unattended run needs a verdict | A phase 1 case opens and renders unchanged. An unattended run on replay cannot make a person-only change, reach a host off the list or call a tool outside its role. The planted-instruction case passes. |
| 2b | Triggers and the coordinator, with a verifier run on each finding | On a replayed incident the harness rebuilds an agreed share of the reviewed record within an agreed number of prompts, and beats the phase 1 toolkit by the agreed margin with no rise in wrong findings |
| 2c | Whichever of these phase 1 marked build: verifier gate on person-driven findings outside the phase 1 policy, acceptance by policy, sweeps on a timer, automatic leads from playbooks | Each part stays only if switching it off makes its measure worse on replay |
| 2d | Liaison in the incident chat with the roster check and a preventive control on chat history, once the out-of-band channel is decided (decision 12) | Responders get answers from the record in chat during a tabletop. A roster lookup that fails, a member removed and a member who joins while a reply is being posted each end with no incident data shown to them. |
| 2e | Transcript feed, decision capture and read-back | The responder timeline from a tabletop call matches the scribe's notes |
| Later | Scheduled hunts, detections drafted from hunt findings, a gateway read of XSIAM rules, exercise scoring, action proposals through a person-only approval path and the phone bridge | Set after phase 2 |

Stage 0a is text on top of what the team already runs, so it gives the first
results and the baseline within days and before any service is built. Stage
0b tests the playbooks, which every later stage reuses, and records the
failures that justify a shared record. What stage 0 lacks is what the record
adds: one responder's log is not shared, nothing checks a label or keeps a
correction, and no view is rendered by code.

The requirements record those failures from past incidents, so a shared
record is expected. Stage 0b decides how much of it stage 1a builds. If stage
0b records none, stage 1a waits.

### Each stage 1b part is built on evidence from use

| Part | Build it when |
| --- | --- |
| The `stands` verdict rule and `add_verdict`. The phase 1 verdict policy switches on with them. | A person accepts findings that a later check overturns |
| Gap rules, starting with two | A review finds a miss that a rule would have listed |
| `neighbours` and `provenance` | Briefs written by hand leave out record items a subagent needed, or readers ask why the record says something and the answer takes too long |
| `paths`, `reach` and `dependants` | Questions about lateral movement or blast radius are answered wrongly from lists |
| The structural report check, and report templates beyond the first | Reports carry statements with no record item behind them |
| Capture, count and audit hooks | A reviewer needs rows that a pointer does not give, or counting prompts by hand costs too much |
| Attack Flow export | A reader outside the team asks for it |
| A second client, with `get_playbook` if it has no skill folders | A second client is in use |
| Replay scoring in code | Hand scoring of one repeatable exercise works and is too slow |

## Story coverage

Phase 1 status is met, partly met or deferred. Met means the design covers the
story, and each story's acceptance test is written with the stage that builds
it. Where phase 1 only partly meets a story, the last column names what
completes it.

| Story | Phase 1 | How in phase 1, and what completes it |
| --- | --- | --- |
| INV-1 | Partly | Answers cite record items with their evidence. An XSIAM result is a pointer unless capture is on, so the rows behind an answer cannot always be read again. Capture completes it. |
| INV-2 | Met from stage 1a | Entities and events join the sources. Files and screenshots are read with the client's own tools. |
| INV-3 | Partly | Subagents work leads in parallel where the client has them, started by the session. The coordinator completes it. |
| INV-4, INV-6 | Partly | Playbooks name the log source for each check, and `first-hour` runs `dataset_health(check_expected=true)`, which needs the operator's list of expected sources. Retention limits and parsing failures are found only where a check meets them. |
| INV-5 | Partly | Technique ids on events and the `attack-path` playbook. The environment graph is decision 13. |
| AUT-1 | Partly | `first-hour` runs from one prompt, and a person has to start the session. Triggers complete it. |
| AUT-2 | Partly | The lead list exists, and the session and the person order the work. The coordinator completes it. |
| AUT-3 | Partly | Entity playbooks run the checks, and `gaps()` lists what is outstanding. Automatic leads complete it. |
| AUT-4 | Partly | A verifier checks the classes the policy names and whatever the person asks. The gate on every finding completes it. |
| AUT-5 | Partly | Gap rules run on request. The timer completes it. |
| AUT-6 | Partly | The record marks what depends on a changed item, and a session re-tests it when asked. The coordinator completes it. |
| AUT-7 | Partly | The session reports blockers in its own chat, and `confirm` gathers what waits for a person. Notice outside the session comes with the coordinator. |
| REC-1 to REC-7, REC-10 | Met from stage 1a | Record, renderers and person-only corrections. The separate attacker and responder timelines follow the combined one. |
| REC-8 | Partly | Every item carries observed or inferred and its evidence. The structural report check is a stage 1b part and does not judge meaning. |
| REC-11 | Met from stage 1a | The indicator register. In stage 0 it is a table the `indicators` playbook keeps. |
| REC-9 | Partly | A person states decisions and the session logs them for read-back. Capture from the call completes it. |
| CALL-1 to CALL-7 | Deferred | The person relays. Call-request leads measure the need. CALL-4 gets a delivery test when the liaison is built, and CALL-7 is decided before it (decision 12). |
| REP-1 to REP-4 | Met from stage 1a | Report playbooks fill templates from the record. Stage 0 has one template for the situation report and the handover note, filled by the session. |
| HUNT-1, HUNT-2 | Met from stage 1a | The `hunt` playbook, mode `hunt`, the gateway budget and coverage notes |
| HUNT-3, HUNT-4 | Deferred | After phase 2 |
| HUNT-5 | Partly | The `indicators` playbook back-tests each indicator, sets its tier and drafts rules. A person loads them. Reading live rules needs a gateway tool (decision 17). |
| EX-1 | Met from stage 1a | Case mode |
| EX-2 | Deferred | After phase 2 |
| EX-3 | Partly | Replay cases are gathered in stage 0 and scored by hand. Scoring in code is a stage 1b part. Replay depends on source logs that can still be queried, a fixed clock and staged evidence. |
| CTL-1 to CTL-7 | Partly | See [the controls table](#the-gateway-and-the-record-service-enforce-most-of-the-controls). Hardening in 2a completes most of them. Model spend caps come with the coordinator in 2b, the retention job is its own piece of work, and no test makes resistance to planted instructions complete. |
| CTL-8 | Deferred | Decision 12, settled before the liaison is built |
| CTL-9 | Partly | Confidence and coverage notes are required fields. They record what was searched and not everything that should have been. |
| LRN-1 | Met | `capture-lessons` proposes playbook changes for review |
| LRN-2 | Partly | Corrections are logged by code. Re-check prompts are logged by instruction, or by the prompt-count hook. |

## Decisions needed

Before phase 1:

1. Which model deployment is approved for incident data, and on what retention
   terms. In phase 1 this covers the client each responder uses and the
   transcripts it keeps on the workstation. In phase 2 the Agent SDK keeps
   tools and state on your host, but every prompt still goes to the model
   endpoint. Claude Managed Agents is not eligible for zero data retention.
2. Whether the record service is the source of truth with a one-way mirror to
   the case tool in use, or DFIR-IRIS holds the record with custom attributes.
   This design assumes the first.
3. Where the code lives. The gateway carries the upstream Palo Alto Networks
   licence, so the record service, the playbooks and the harness fit better in
   a separate repository as clients of the gateway.
4. How long raw evidence and the record built from it are kept for incidents,
   hunts and exercises, and who may place a legal hold.
5. Which gateway deployment and grants toolkit sessions use. This design
   assumes one with endpoint scripts and file retrieval off.
6. The gateway's audit interface. The record service needs a receipt for each
   query: call id, principal, case, tool, dataset, run time, outcome, cache
   origin and units, for typed queries, continuations, helpers, failures and
   cache hits. Today's audit events lack the `query_id` of a successful
   `query_dataset`, and for helper queries the cache flag and the units. Also
   to decide: how receipts reach the record service and how long they are
   kept, how a file reaches it, and whether query results are captured in
   phase 1. Capture puts result rows in the record store. It needs a client
   with hooks, or the record service reading the gateway's replay cache,
   which is off by default and has no interface for other services.
7. Which clients are supported first. Each one needs its own role definitions,
   hooks and session profile, and managed settings to hold the profile.
8. The phase 1 policy: which finding classes need a verdict, who the approvers
   are on a case and who may be added to a roster. Decision 16 covers how an
   approval is given.
9. The comparison of the three setups, the target for each phase 1 measure,
   the least evidence that settles each decision, the number of cases and who
   reviews them. Targets set after the data is in would be fitted to it.

Before the phase 2 parts they gate:

10. Who may approve actions, and through which channel. The channel must be
    one the agent cannot answer: elicitation that fails closed without a
    person's response on a host where no code can answer it, or a separate
    approval broker.
11. Which platform the calls run on, which channel is the fallback, and which
    control keeps chat history from people who join later.
12. Whether the agent's identity must work when Entra is the victim, and which
    out-of-band channel the response uses. Both are settled before the
    liaison is built.
13. Whether to add an environment graph of possible paths as a read-only
    source, which tool builds it and where it is kept. It maps attack paths
    through the estate, so it needs the same protection as the record.
14. Whether the gateway tracks one case budget across principals. It tracks
    the case budget for each principal today, so each role identity on a case
    gets the full limit. The coordinator only watches the case total and stops
    new assignments. A hard limit needs one budget that every identity on the
    case draws from, with each query reserving its units before it runs. If a
    hard limit is wanted before unattended runs, that gateway change comes
    before stage 2b.

Added after an adversarial review, and needed before stage 1a:

15. The disclosure rule for a shared case: whether joining a roster shares
    every finding, whether captured rows follow the reader's dataset grants
    as this design assumes, how the record service learns the reader's
    groups, and how rendered files are protected.
16. The approval boundary for person-only acts: a browser page with its own
    sign-in and second factor, a separate device or an approval broker. It
    has to sit outside anything a session can run. Decision 10 asks the same
    question for actions on systems.
17. Indicator alerting: the back-test window and the hit counts that set each
    tier, who may load a rule into XSIAM, how long an incident rule lives,
    and whether the gateway gains a read-only tool for XSIAM's rules and
    indicator list once the API has been checked.
