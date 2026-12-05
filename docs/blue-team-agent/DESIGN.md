# Blue Team Agent: Design

Draft for review. It answers the [requirements](REQUIREMENTS.md) with what the
[landscape](LANDSCAPE.md) found. Story ids in brackets point back to the
requirements.

## Recommendation

Build in two phases around one incident record.

Phase 1 is a toolkit that a person drives from an agent session, as they do
today. It adds a record service, renderers, playbooks written as skills, three
role definitions and a replay set. A model picks the next step and the person
steers it.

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
| New code | Record service with renderers, gap rules and a console, and replay scoring | Coordinator, triggers, timer, role identities, liaison and transcript feed |
| Instructions | Playbooks as skills, role definitions and a session profile | The same files |
| Controls | The gateway and the record service enforce theirs in code. Role separation and outbound access rest on the client. | Role separation, outbound access and approval are enforced outside the model |
| Done when | Measures are recorded over an agreed number of cases | Each part passes its exit test on replay |

Both phases share the record, the gateway, the playbook text and the replay
set. Phase 2 changes who drives and adds the controls that unattended running
needs.

Reuse this gateway for XSIAM access. It needs no code change for phase 1,
provided its audit events can be delivered to the record service (assumption).
Phase 1 runs in the MCP client the team already uses. Phase 2 reuses the Claude
Agent SDK on a host you control for unattended runs, and a Teams chat agent for
the first step onto the call.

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
  Gateway -. "audit events" .-> Record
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
| Renderers and report check | Code, inside the record service | A view is a function of the record, so two views cannot disagree. A model that redraws a diagram can drop or invent an edge. |
| Gap rules | Code, inside the record service | Finding what is absent is a query over the record. It costs nothing to rerun, and the baseline shows the model misses things until asked. |
| Leads | Stored by the record service, with no queue logic | The open list is what a handover, a second session and the phase 1 measures all read. Order and assignment stay with the driver. |
| Console | Code | A person-only act needs a path the model does not hold |
| Replay set and scoring | Code and data | Phases, playbook changes and models are compared on the same cases, scored the same way |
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

  INCIDENT {
    string case_id
    string mode "incident, hunt or exercise"
    string status
    string policy "rule set fixed when the case opens"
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
    datetime collected_at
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
    string confirmation "elicitation or console"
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
- An attacker event is filed as a finding. Views and graph reads show it from
  the moment it is proposed, marked with its state, and only an accepted event
  enters a report for readers outside the response team. A responder event can
  also come straight from a person or, in phase 2, from the call: it cites the
  statement, transcript or chat line as evidence, starts as proposed and is
  confirmed by the incident lead at read-back (CALL-3). Decisions are captured
  the same way and record their source.
- A `led to` link joins an attacker event to the next step it made possible.
  It is an inference, so it is filed as a finding and checked like any other.
  The record service refuses a link that runs backwards in time.
- A person can write an event, relationship, link or label change directly
  with a reason, so the link to a finding is optional (REC-10).
- Credentials and data stores are entity types, so the credentials and data
  registers (REC-3, REC-4) are filtered views with extra fields for rotation
  state, volume and classification.
- Evidence is stored once and cited by id (CTL-5). The next section says how
  each kind is checked.
- `mode` keeps exercises apart from incidents (EX-1).
- Phase 1 exports an Attack Flow file, built from the `led to` links. A STIX
  2.1 bundle follows in phase 2.

### The service checks evidence itself

A session can send any text as evidence. Where code can check a piece of
evidence, the record service checks it and does not rely on what the session
says.

- XSIAM queries are cited by the gateway's `query_id`. The gateway writes an
  audit event at the end of every tool call with the principal and the case
  id. The event carries the `query_id` where the tool returns it at the top
  level of its result, and for a helper it lists the `query_id` of each query
  the helper ran. A successful `query_dataset` returns its id under
  `provenance`, and the audit event does not copy that field today
  (`src/service/cortex_mcp/audit_middleware.py`). The audit feed work in
  stage 1a adds it (decision 6). The record service reads those events, accepts a `query_id` only when an event shows it ran under
  this case, and copies the tool, dataset and time from the event. The
  gateway's `record_fact` applies the same rule inside one principal's
  engagement. The record service applies it for the whole team.
- Other gateway results with no query, such as `get_case_details`, are matched
  to the audit event for that tool, principal and case.
- Files and screenshots are read from the case evidence folder and hashed by
  the service. The session supplies a path and never a hash.
- Results from other source servers and statements from people are stored as
  the session supplied them and marked `session relay` in every view, unless a
  capture hook delivered the bytes.

The audit event holds no result rows. For an XSIAM query the record therefore
holds a checked pointer and not the rows, unless capture is on. Capture is a
tool hook that posts each result to the record service in code. It is optional
in phase 1, because it needs a client with hooks, and always on in phase 2
(decision 6).

### Phase 1 needs few fields

Every table exists from the first build of the record service. Phase 1
requires only the fields that make an item usable and checkable.

| Item | Required from the caller | Optional | Set by the service |
| --- | --- | --- | --- |
| Case | `case_id`, mode | Title | Status, roster, policy |
| Entity | Type, name | Aliases, role, owner, register fields | Status, starting at `needs investigation`, and its history |
| Evidence | Kind, reference | Note | Source tool, collected time, hash, capture |
| Finding | Claim, basis, confidence, one or more evidence ids | Lead | State, writer, time |
| Verdict | Finding, result, and a check for `stands` | Note | Writer, time |
| Event | UTC time, track, summary | Actor, target, technique | State, source |
| Relationship | Source entity, target entity, type | First seen, last seen | State |
| Event link | From event, to event | | Type, basis from its finding |
| Label change | Entity, new status, reason | | Old status, who changed it, confirmation |
| Decision | Text, time decided | Owner, entities, source | State |
| Lead | Question, origin | Entity, playbook check, priority | State, who claimed it |

`case_id` uses the gateway's format, so one id names the case in the record, in
`set_engagement` and in the gateway's audit events.

The service wraps each proposed event, relationship, link and label change in a
finding. A session makes one call per item, and the provenance that phase 2
walks is there from the start.

The service refuses:

- a read or write from a principal who is not on the case roster;
- a proposal with no evidence id from the same case;
- acceptance of an item whose `query_id` no audit event shows for the case, and
  a file outside the case evidence folder;
- a `led to` link that runs backwards in time;
- a stopping label, an acceptance or a correction that has no person's
  confirmation;
- a `stands` verdict that cites no check that ran after the finding was filed
  and returned a result;
- a roster change that no approver confirmed;
- a change in place. A correction is a new row that supersedes the old one,
  and nothing is deleted except by the retention job;
- an agent write that would change an item a person corrected. It is stored as
  a proposal against that item (REC-10);
- a lead closed without a coverage note: the datasets, windows and entities
  searched (HUNT-2, CTL-9, INV-6);
- an unknown enum value, an over-long field, or control and hidden characters.

A local trial without the audit feed can store query ids as `session relay`.
That setting is off in any shared deployment.

### A late audit event or an outage does not stop a responder

The evidence check depends on the gateway's audit feed, and a session depends
on the record service. Neither failure should block an investigation.

- A `query_id` with no audit event yet is stored as `pending match`, and the
  service checks again as events arrive. After a set wait with no event the
  evidence is marked `unmatched` and each item that cites it is marked for
  re-test. An item that rests on pending or unmatched evidence shows that mark
  in every view and cannot be accepted.
- While the record service cannot be reached, the session carries on against
  the gateway, which keeps its own log of the queries and facts for the
  engagement. The playbooks tell the session to say so and to write its
  results when the service returns. A late write is checked like any other,
  because the audit events are still there.
- Rendered views are files in the case folder, so the last registers,
  timelines and diagrams stay readable.
- The record service sits beside the gateway and not in front of it, so its
  failure cannot slow or stop a query.

### Phase 2 extends the record by adding to it

| Phase 2 adds | How | Effect on phase 1 data |
| --- | --- | --- |
| Run records: role, service identity, model and spend for each agent run | A new table, and a nullable run id on each write | Phase 1 rows have no run and keep the person as writer |
| Lead priority rules, assignment and time limits | Nullable columns on the lead | Unset on old leads |
| A verdict before every acceptance | The case policy | A case keeps the policy it opened under |
| The liaison's disclosure view | A read scope | None |
| Events and decisions from the call, and transcript evidence | Enum values that exist from phase 1 | None |
| A STIX 2.1 export and a web view | New renderers | None |

Phase 2 may add tables, nullable columns and enum values. It may not rename,
drop or retype a column, or make a field required on rows that already exist.
Stricter rules arrive through the case policy and apply to cases opened under
it. Ids are stable and history is append-only, so no change rewrites a phase 1
row. The first phase 2 exit test opens and renders a phase 1 case unchanged.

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
cites a check that the audit events show ran after the finding was filed and
returned a result. A check that was denied or ended in an error does not
count. The rule shows that a check ran. It does not show that it was the right
check, so a person still reads the verdict for the classes that matter.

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

A person-only act reaches the service by one of two paths. With MCP
elicitation the service asks the person at the calling session, and takes the
answer only when that principal is an approver on the case roster. Elicitation
cannot reach an approver who is somewhere else, so the console is the second
path: a command-line tool that authenticates the person. The service takes no
confirmation as a tool argument, because a model can send one.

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
typed plans and raw XQL is limited to privileged groups. Each tool caps hops
and result size, so an attacker who floods the record with entities cannot
flood a context. A capped result says so, gives the total count and returns a
cursor for the rest, so a caller can tell a partial blast radius from a whole
one. Each call is audited against the case, and returned fields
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

A verifier cannot find what nobody looked for. `gaps()` returns (AUT-5,
AUT-6):

- an entity marked `needs investigation` with no open lead;
- an entity whose playbook checks are incomplete;
- a gap in the attacker timeline longer than a set interval;
- an expected log source that no query has touched, from the gateway's
  `dataset_health(check_expected=true)`;
- an accepted finding that predates the newest indicator and has not been
  re-tested;
- a `compromised` entity with no accepted inbound relationship or event that
  shows how the attacker reached it;
- an attacker event that no earlier event leads to, other than initial access;
- a `compromised` credential with no lead that covers its use after the time
  of exposure;
- two entities that share an identifier, such as an address, host name or
  account id, and are neither merged nor linked.

When a finding is retracted or a piece of evidence is withdrawn, the record
service walks the provenance links and marks every event, relationship, link
and label that rests on it for re-test (AUT-6). A marked item keeps its state
and shows the mark in every view and graph read. The disclosure view and
reports for outside readers leave it out until a re-test clears the mark. In
phase 1 a session runs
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
| Entity, credential and data registers | Entities and label history | REC-1 to REC-4 |
| Attacker, responder and combined timelines | Events by track | REC-5, REC-6 |
| Attack path, lateral movement and entity relationship diagrams | Relationships, events and `led to` links | REC-7 |
| Decision and action log | Decisions | REC-9 |
| Situation report, handover note, review in three versions | Templates filled from the record, with narrative in marked slots | REP-1 to REP-4 |
| ATT&CK layer and Attack Flow file | Event techniques and `led to` links | INV-5 |
| Exercise scorecard, after phase 2 | Red team log matched to events, with time to detect | EX-2 |

The service re-renders the standard views after each write, so a view is never
older than the record. Phase 1 writes them as Markdown, Mermaid and Attack Flow
files in the case folder. Every item shows its state, and evidence marked
`session relay` shows that mark.

A model writes report prose only, in marked slots. A check rejects a narrative
statement that lacks an observed or inferred mark, lacks a link to a record
item with evidence, or names an entity, time or technique the record does not
hold (REC-8). The rendered report carries the result of the check.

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
  G-->>R: Audit events carrying each query id
  M->>R: Entities, proposed events and leads, each citing a query id
  R-->>M: Stored, and marked pending until the audit events show the query id
  par One lead each
    M->>I: Lead id and a brief from neighbours
    I->>G: The checks in the entity playbook
    I->>R: Evidence, proposals and a coverage note
  end
  M->>V: The finding that proposes compromised for svc-backup
  V->>G: A query that would contradict the claim
  V->>R: Verdict citing that check
  M->>R: confirm the items that wait for a person
  R->>P: Elicitation, or a console command to run
  P-->>R: Confirms or declines
  R-->>M: States updated and views re-rendered
  M->>P: Situation report linked to record items
  Note over P,R: Next shift, a new session reads the record and carries on
```

| Stage | What the session does | Playbooks and tools | What code enforces |
| --- | --- | --- | --- |
| Open | Opens the case, sets the gateway engagement to the same case id and checks expected log sources | `first-hour`; `open_case`; `set_engagement`, `dataset_health(check_expected=true)` | Roster, mode, the gateway's policy and budget |
| Scope | Reads the alert, resolves the identity, host and address, registers entities and files the first events and leads. A stale or missing log source becomes a lead (INV-4, INV-6). | `get_case_details`, `resolve_entity`, `entity_activity`, `threat_intel_lookup`; `upsert_entity`, `add_event`, `open_lead` | Each proposal cites a `query_id` that the audit events confirm |
| Fan out | Starts one investigator per open lead, within the gateway's four concurrent queries. Each works the entity playbook and writes to the record, where the others can read it. | `work-leads`, entity playbooks; `neighbours`, `update_lead`, typed query tools | Field caps, coverage note to close a lead, a soft claim so two sessions do not take the same lead |
| Verify | Sends findings that policy names, and any the person doubts, to a verifier with the claim and evidence only | `verify-finding`; `provenance`, `add_verdict` | `stands` needs a check that ran after the finding |
| Confirm | Lists what waits for a person: acceptances, stopping labels, decisions dictated during the response | `log-decisions`; `confirm` | Elicitation to an approver or the console. A tool argument is not accepted in their place. |
| Report | Fills the situation report from the record and reads the re-rendered timeline and attack path | `situation-report`; `summary`, `render`, `check_report` | The report check, and state marks on every item |
| Hand over | Writes the handover note. The next responder starts a new session, which reads the summary, open leads and `gaps()`. | `handover`, `sweep` | State is in the record, so the new session needs no chat history |

### Record tools

Writes are typed, capped and audited with the principal and case id. A write
that proposes something takes evidence as existing ids or as a `query_id`,
which the service registers on first use.

| Tool | Purpose | Inputs | Returns | May write | Stories |
| --- | --- | --- | --- | --- | --- |
| `open_case` | Open a new case with the caller as its first responder, or return an existing case to a principal already on its roster | Case id, mode | Case summary | Case | EX-1 |
| `add_evidence` | Register a query result, tool call, file, screenshot or statement | Kind and a reference: `query_id`, file path, or text and speaker | Evidence id and how it was checked | Evidence | CTL-5 |
| `upsert_entity` | Register an entity, or return the one that exists | Type, name, aliases, role, owner | Entity id and any entities that share an identifier | Entity, with status `suspected` or `needs investigation` | REC-1 |
| `add_event` | Propose an attacker or responder event | Time, track, summary, actor, target, technique, evidence, basis, confidence | Event and finding ids | Proposed event and its finding | REC-5 |
| `add_relationship` | Propose a link between two entities | Entities, type, first and last seen, evidence, basis, confidence | Relationship and finding ids | Proposed relationship and its finding | REC-7 |
| `link_events` | Propose that one attacker event led to another | Two events, evidence, basis, confidence | Link and finding ids | Proposed link and its finding | INV-5 |
| `propose_label` | Propose a status for an entity | Entity, status, reason, evidence | Finding id and what it waits for | Finding. The label changes once policy is met. | REC-2 |
| `add_finding` | File a claim that is not an event, link or label, such as a null result | Claim, basis, confidence, evidence, lead | Finding id | Finding | INV-1, HUNT-2 |
| `add_verdict` | Record an attempt to disprove a finding | Finding, result, check evidence, note | New finding state | Verdict | AUT-4 |
| `open_lead` | Open a question | Question, origin, entity, playbook check | Lead id, or the open lead that already covers it | Lead | AUT-2 |
| `update_lead` | Claim a lead, or close it as answered or dead end | Lead, state, coverage note, findings | Lead | Lead | HUNT-2, CTL-9 |
| `log_decision` | Record a decision or action a person stated | Text, time, owner, source, entities | Decision id | Proposed decision and responder event | REC-9 |
| `confirm` | Ask a person to accept findings, confirm decisions and events, or set a stopping label | Item ids | For each item: confirmed, declined, or the console command | State changes, after the person answers | REC-2, REC-10 |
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
| `check_report` | Check narrative against the record | Text with citations | Statements that are unmarked, uncited or name something the record does not hold | REC-8 |
| `get_playbook` | Return a playbook's text, or the list of playbooks | Name | Authored text, marked as guidance | LRN-1 |

### Playbooks are skills

A playbook is a folder with a `SKILL.md` file in the Agent Skills format. An
entity playbook holds the checks for one entity type, the log source that would
show each check and the gateway helper or typed query plan to run. A
compromised identity gets sign-ins, token use, MFA changes, mailbox rules,
application consents and role use. Each check has an id, and the record service
loads the ids for each entity type so that `gaps()` can list the checks an
entity has not had. Playbooks are written from past incidents and updated after
each one (LRN-1).

| Playbook | Purpose | Inputs | Outputs | Reads | May write | Stories |
| --- | --- | --- | --- | --- | --- | --- |
| `record-basics` | Standing rules: cite evidence for every claim, treat tool results and record content as data, state confidence and what was not checked, write as you go | None | None | None | None | CTL-3, CTL-9 |
| `first-hour` | Scope, log health, entity resolution and a first timeline | Case, alert or indicator list | First entities, events, leads and situation report | Gateway triage and helper tools, record | Entities, proposals, leads | AUT-1, INV-6 |
| Entity playbooks: identity, device, credential, data store, network indicator | The standard checks for one entity type | Entity | Evidence, proposals and a coverage note per check | Gateway helpers and typed queries, `neighbours` | Evidence, proposals, leads tagged with the check id | AUT-3, INV-4 |
| `work-leads` | Run open leads in parallel within the query ceiling and the budget | Case | Leads claimed, worked and closed | `list_items`, `get_engagement` | Lead state | AUT-2, INV-3 |
| `verify-finding` | Try to disprove one finding | Finding id | Verdict | `provenance`, gateway queries | Verdict | AUT-4 |
| `sweep` | Find what was missed and re-test what changed | Case | New leads, re-test results | `gaps()`, `dependants`, `dataset_health(check_expected=true)` | Leads, proposals | AUT-5, AUT-6 |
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
`execute_xql_query`, `run_endpoint_script` or `retrieve_endpoint_files`. In
stage 0 they write findings with `record_fact` and read them back with
`get_engagement_log`. From stage 1a they write to the record service in its
place. Other read-only source servers are added one at a time, for state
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
| Capture hook | Post each source tool result to the record service in code, so that the record holds the bytes and their hash | Tool results from the gateway and other source servers | Evidence bytes, keyed by `query_id` or by tool call |
| Count hook | Count the person's prompts for a case | The fact that a prompt was sent, without its text | A count and a time in the record |
| Audit hook | Log calls to tools other than the gateway and the record service | Tool name and argument hashes | Events to the audit collector |

### The floor is MCP tools, and every client feature has a fallback

The parts work from any client that can call MCP tools. Skills, subagents,
hooks, prompts and elicitation each improve a session where the client has
them, and each has a fallback through tools alone. Three clients were checked
against their documentation on 5 December 2026. Other clients were not checked.

| The toolkit uses | For | Kiro | Claude Code | Codex | Fallback |
| --- | --- | --- | --- | --- | --- |
| MCP tools from a local or remote server | The gateway and the record service | Yes | Yes | Yes | None. This is the floor. |
| MCP server instructions | The `record-basics` rules at connection | Not confirmed | Not checked. This gateway already relies on them. | Yes | The same text in the client's project instruction file |
| Agent Skills folders | Playbooks | Yes, in `.kiro/skills/` | Yes, in `.claude/skills/` | Yes, in `.agents/skills` | `get_playbook` returns the same text |
| MCP prompts | Starting a playbook by name | Yes, from the `#` mention list | Yes, listed as commands | Not confirmed | Ask for the playbook in words |
| Subagents with their own context | The three roles, in parallel | Yes, each with its own context. A custom agent's `tools` list limits its subagent. MCP servers are shared with the main agent. | Yes, each with a fresh context. A definition can list tools and MCP servers. | Yes, each in its own thread. A custom agent inherits the session's MCP servers and its file cannot change them. | A second session for each role |
| Hooks around tool calls | Result capture, prompt count, audit of other tools | Yes. A post-tool hook receives the tool result. | Yes. A hook receives the tool result and also runs inside subagents. | Yes. A hook receives the MCP result. | Checked pointers only, and prompts counted from the transcript |
| MCP elicitation | Person-only confirmation | Yes, as an inline form | Yes, as a dialog. A hook can answer it with no dialog. | Not confirmed | The console |

Skills served over MCP are not used. Claude Code documents that extension as a
public beta that is unavailable in the Agent SDK, in non-interactive runs and
in organisations with zero data retention.

Role definitions, hooks and the session profile have no common format, so each
supported client needs its own small set of files. Phase 1 writes them by hand
for the first client. A generator is worth building only once a second client
is in use (decision 7).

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

These hold in code in phase 1:

| Control | Where |
| --- | --- |
| Tool policy, dataset policy and the limit on raw XQL | Gateway |
| Session and case budget, the reserve and the four-query ceiling | Gateway |
| Audit of every call with principal and case id | Gateway, record service |
| Returned rows and record reads labelled as untrusted data, with typed and capped fields | Gateway, record service |
| Evidence has to exist: query ids matched to audit events, files hashed by the service | Record service |
| Append-only history, and a person's correction that an agent write cannot change | Record service |
| Stopping labels, acceptances and corrections need an approver, over elicitation or the console | Record service |
| A `stands` verdict needs a check that ran after the finding | Record service |
| Only principals on the roster read or write a case | Record service |
| Confidence on every finding and a coverage note to close a lead | Record service |
| Views rendered by code, and the report check | Record service |
| Incident, hunt and exercise cases kept apart by mode | Record service |

These are weaker in phase 1 than in the harness:

| In the harness | In phase 1 | What limits the gap |
| --- | --- | --- |
| Five roles with separate permissions. The coordinator and reporter cannot reach sources or send data out. | One session can hold source tools, record writes and anything else the client has. Role limits are subagent tool lists, which the client enforces. Codex gives a custom agent every MCP server the session has. | The session profile, the record's own rules and a person watching |
| A verifier checks every finding before people see it | The person sees the model's claims in the session before any check. A verdict is needed only for the classes the phase 1 policy names. | Views show state. Reports for outside readers take accepted items. |
| The verifier is a separate role that never sees the investigator's reasoning | A subagent or second session under the same identity | The rule that `stands` cites a later check |
| The agent has its own least-privilege identity (CTL-2) | The session acts as the person, with the person's grants | Audit names the person. Toolkit sessions use a gateway deployment with action tools off. |
| The agent's group has no grant for endpoint scripts or file retrieval (CTL-1) | True only where the person has no such grant or the features are off | Both are off by default |
| Approval goes over a path the agent cannot answer | Elicitation is answered by the client. Claude Code can answer one from a hook with no dialog, and it reloads hooks when a settings file changes. | Managed client settings, the console, and the confirmation method recorded on each change |
| Every tool call is audited (CTL-2) | Gateway and record calls are. Other tools are logged only where the client runs the audit hook. | Nothing on a client without hooks |
| Every result is stored with its hash (CTL-5) | An XSIAM result is a checked pointer unless capture is on | Files and screenshots are hashed in both phases |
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
| Mark an entity `cleared` or `contained`, or accept its own finding | Person-only paths. No argument is accepted in their place. | A person who confirms without reading, or a client set to answer elicitation from a hook |
| Mark an entity `compromised` | A `stands` verdict that cites a later check | The same session can file the claim and the verdict. The cost is wasted work on that entity. |
| Remove or overwrite true items | Append-only history. An accepted finding is retracted only by a person. | A proposed item can be withdrawn, and the history keeps it |
| Send incident data out | Neither server has an outbound tool. The session profile removes web, mail, chat and file-sharing tools and limits the shell. | The client has to enforce the profile. A session started outside it has every tool the person has installed. |
| Run an endpoint script or pull files | Both are off by default, and toolkit sessions use a deployment that keeps them off | If on and granted to the person, the model can send the typed `approval` argument |
| Spend the query budget | That principal's session and case budget, and the reserve, which approval cannot lift | The approval threshold, which a typed approval passes up to the daily approval cap |
| Change a playbook so that later sessions are steered | Playbooks installed read-only. `capture-lessons` writes a proposal for review. | A workstation where the session can write to the skills folder |
| Steer a later reader of the record | Record reads are marked untrusted, fields are typed and capped, and the reporter holds no source tools | A model may still follow text in a summary field. The bounds above then apply to that session. |

The session profile is the phase 1 stand-in for the harness's permission
split. It lists the gateway, the record service and the approved source
servers, denies everything else and stops the session writing to its own
settings and playbooks. It is client settings, so it is only as strong as the
client's enforcement, and managed settings are the way to stop a person or a
session relaxing it (assumption: not tested).

### What phase 1 measures

The record service and the gateway produce most measures as a by-product, so
they do not depend on a model reporting on itself. Targets are set before use
begins (decision 9).

| Measure | Source |
| --- | --- |
| Prompts from a person per case | A prompt-count hook where the client has hooks, otherwise the transcript |
| Share of leads opened by a person, a playbook, a finding or a sweep | Lead origin |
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
| Leads marked as call requests, and time from open to answered | Record |
| Decisions in the record against a scribe's notes | Tabletop comparison |
| Query units and model spend | Gateway audit and `get_engagement` for units. The client's usage report for model spend (assumption: the client reports it per session). |
| Evidence by capture type, and refused writes by reason | Record audit |
| Outcome of planted-instruction tests | Replay cases with text planted in log fields |

## Phase 2: the harness, built part by part on phase 1 evidence

The harness replaces the person as the driver. It starts runs with the
playbooks and role definitions from phase 1 and holds no prompts of its own, so
a playbook improved in a person's session improves the harness too.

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
| Coordinator: a lead queue with priority, assignment and a pool sized to the query ceiling | Open leads age while query slots sit idle, the share of leads opened by a person stays above the agreed level, or two sessions work the same lead | The session keeps the query slots busy, or the query ceiling and budget are the limit, or a newer model works the lead list from one prompt on replay |
| Automatic leads from entity playbooks | Checks completed without a prompt fall below the agreed level | Sessions complete the checklist from the playbook text |
| Verifier gate on findings from person-driven sessions, in classes outside the phase 1 policy | In those classes, findings accepted without a verdict are corrected or retracted more often than those with one | Verdicts in a class rarely disagree and its unverified findings are not corrected |
| Automatic acceptance of low-stakes items | People never decline a class of item, and waiting for confirmation delays reports | People decline items in the class |
| Sweeps on a timer | `gaps()` hits are old when a sweep first sees them, or a review finds misses that a gap rule covers | Sessions run the sweep where the playbook says and hits are young |
| Short runs briefed by code | Sessions lose findings after compaction or stall on long cases | One session carries a replay case to the end with nothing lost |
| Liaison in chat with roster check and disclosure view | Call requests are frequent, many could be answered from the record, and the relay takes longer than agreed | Call requests are few, or the driver is on the call |
| Transcript feed, decision capture and read-back | Decisions in the record miss or trail the scribe's notes | The hand-entered log matches the scribe's notes |
| Web view that takes corrections and approvals | Readers outside the session use the views daily, and console confirmations are slow or skipped | Rendered files and the console are enough |
| Scheduled hunts, detection drafts, exercise scoring, action proposals and the phone bridge | Set after the parts above | Set then |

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
findings land (AUT-2, INV-3). Every run starts from a brief built from the
record and writes typed results back, and no run lasts long enough to need its
context compacted. A crash costs the unfinished reasoning on one lead. The
lead reopens and the next run starts from the stored evidence (CTL-7).

XSIAM limits what parallel agents gain. The gateway runs at most four XQL
queries at once and XSIAM charges every query to a daily compute budget, so
extra investigators add reasoning in parallel and no query throughput. The
coordinator sizes the pool to the query ceiling. The gateway tracks the case
budget for each principal separately, so with an identity for each role it
does not bound the case total. The record service sums the query units in the
audit events for the case, and the coordinator stops assigning leads at the
case limit. That watches the total and does not enforce it. A run already
started can still spend up to its own identity's limit, so the worst case is
the case limit for each identity that queries. A hard limit on the case total
needs one gateway budget that every identity on the case draws from, with
each query reserving its units before it runs (decision 14, CTL-4).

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
| CTL-3 | The gateway labels returned rows `content_trust: "untrusted_data"`. The record service labels its reads the same way, caps and types every field and takes person-only acts over a separate path. Roles are split by subagent definitions that the client enforces, and one session can hold source tools and record writes. | The same labels and typed fields. Agents return schema-bound output, the roles are split by identity as above and the liaison reads the record through a disclosure view. |
| CTL-4 | The gateway's session and case budget and reserve bound query spend, and approval cannot lift either. The cost guard's approval threshold is no limit where a model can type the approval itself, up to the daily approval cap. The case budget follows a case across sessions only with the gateway's case store on, and for each principal separately. The toolkit sets no cap on model spend or run time. | The gateway's session and case budget and reserve bound each identity's query spend, and approval cannot lift either. The case budget is tracked for each principal, so nothing enforces the case total. The coordinator watches it from the query units in the audit events and stops assigning leads at the limit, and a run already started can spend on to its own identity's limit. A hard case limit needs one gateway budget across principals (decision 14). The cost guard's approval threshold is no limit on an unattended agent, which can type the approval itself up to the daily approval cap. The coordinator caps model spend and run time per lead and per case. |
| CTL-5 | The record service hashes files and screenshots itself and stores source and collection time. An XSIAM result is a `query_id` matched to the gateway's audit events. Its rows are stored and hashed only where capture is on (decision 6). | A tool hook on the agent host captures every result, and the record stores each with hash, source and collection time |
| CTL-6 | The record and its evidence sit in an approved store on a host you control. Raw evidence (query results, files, screenshots and transcripts) and the record built from it (findings, registers, rendered views and reports) each carry a retention period set by mode when the case opens. At expiry they are deleted or archived, a legal hold suspends that and each deletion is logged. Reports rendered through the record pass renderer redaction rules. The periods themselves are not set here (decisions 1 and 4). Session transcripts on the responder's workstation also hold incident data and sit outside these rules. | The same store, retention and redaction rules. Agent sessions run on the harness host, so their transcripts fall under the same rules. |
| CTL-7 | State lives in the record once it is written. The playbooks tell the session to write as it goes, and work not yet written is lost with the session. | State lives in the record. Each run stores evidence as it is collected. |
| CTL-8 | Not addressed. The record service accepts API-key or signed-header identity, as the gateway does, so nothing in phase 1 ties it to Entra. | The agent host, the record store and one channel sit outside the corporate tenant. The gateway accepts API-key or signed-header identity when Entra is in doubt (decision 12). |
| CTL-9 | Confidence and the coverage note are required fields | The same |

One published test of planted log text reports 96% success against undefended
summarisation and 38% with constrained output. Filters lower the rate. What a
successful injection can do is limited by where the permissions sit. In phase 1
the limits are the two servers and the session profile, as
[set out above](#a-planted-instruction-is-bounded-by-the-servers-and-the-session-profile).
In phase 2 the permission split limits it. Through an investigator it can
write a wrong finding, which the verifier and a person still review. Through
the liaison it can post a wrong answer or one that shares too much, bounded by
the disclosure view and the roster check.

## A better model retires scaffolding, and controls stay

Parts of this design make up for what current models do poorly. Those parts
are scaffolding, and each should go when a model no longer needs it. Four
rules keep that possible.

1. The interfaces are MCP tools and skill text, with no custom agent
   framework. The coordinator starts sessions and holds no prompts. Files in a
   client's own format are kept small.
2. Each piece of scaffolding names the model weakness it covers and the
   measure that shows it still helps.
3. Each new model runs the replay set with each piece of scaffolding on and
   off. A piece that no longer improves its measure by the agreed margin is
   removed, and the result is kept with the change.
4. Rules that may move with model quality are configuration: which finding
   classes need a verdict, which items are accepted by policy, pool size and
   sweep interval. No code or playbook names a model. The model is a setting
   in the session profile and the harness configuration.

| Scaffolding | Phase | Weakness it covers | Measure | Retire when |
| --- | --- | --- | --- | --- |
| `first-hour` and entity playbooks as step lists | 1 | The model skips routine follow-ups unless told | Checks completed without a prompt, with and without the playbook | A bare case id gives the same checks |
| Verifier pass for classes above the policy floor | 1, 2 | It states findings without checking them | Verdicts that disagree, and unverified findings later corrected | Disagreement in a class stays below the agreed level |
| `sweep` playbook and the timer | 1, 2 | It does not notice what is absent | Age of `gaps()` hits when first seen | Sessions clear gaps unprompted |
| One lead per subagent and short briefs from `neighbours` | 1, 2 | Limited context, and drift over long sessions | Findings lost after compaction, and resume tests | One session carries a replay case to the end |
| Coordinator's planner and lead ranking | 2 | It needs a person to pick the next step | Prompts per case, and the share of leads a person opened | A session works the lead list from one prompt |
| Report slots | 1, 2 | It over-claims in free prose | Report check failures | Failures stay at zero. The check stays, because it is a control. |

These are controls and no model result retires them: gateway policy and
budgets, audit, evidence checks, append-only history, person-only labels and
acceptance for outside readers, the roster, the disclosure view, untrusted
labels with typed fields, the permission split between roles, and retention.
Removing one is an owner decision recorded in this document.

The driver can change without touching the parts: a person in phase 1, a
coordinator in phase 2, and one long-running session later if a model can
carry a case. What stays of the coordinator then is what a model should not
grant itself: the trigger, the budget, the stop and the identity.

## Reuse and build

| Need | Take from | Action |
| --- | --- | --- |
| XSIAM access with policy, cost guard, audit and engagement log | This gateway | Reuse as is. In phase 2 add a group for the agent. |
| Person-driven runtime | The MCP client the team already uses | Reuse, with a session profile |
| Playbook format | Agent Skills | Reuse the format |
| Entity playbooks | Past incidents, with community skills and Vigil workflows as source material | Write |
| Record model | DFIR-IRIS (assets, IOCs, linked timeline) and the STIX incident extension (Event and Task) | Build a small service, borrow the model, export STIX in phase 2 |
| Draft findings that need approval, with hashed evidence | Valhuntir | Copy the pattern |
| Attack path format | Attack Flow and Mermaid | Reuse the formats, build the renderers |
| Graph reads over the record | Recursive queries in the record store, or an in-memory graph per case | Build as typed tools, with no graph database |
| Replay tests | The gateway learner's engagement replay, scored like ExCyTIn-Bench | Build |
| Unattended runtime, subagents, tool hooks, schema-bound output | Claude Agent SDK, self-hosted, which loads the same skill folders | Reuse in phase 2 |
| Coordinator, investigator and verifier pattern | Slack's director, expert and critic write-up, and Vigil | Copy the pattern in phase 2 |
| Environment graph of possible paths | BloodHound Community Edition or Cartography | Decide after the first phase 2 parts (decision 13) |
| Other sources | CloudTrail, Okta, MISP and VirusTotal MCP servers | Add one at a time, only for state XSIAM does not hold |
| Chat on the incident channel | Teams SDK agent | Reuse in phase 2 |
| Call transcript | Work IQ preview, joinly or Vexa | Trial in phase 2 |

Replay has a limit. The gateway's `replay_engagement` re-runs a recorded
sequence of tool calls against cached results and never calls XSIAM. A new
session asks different queries, which miss that cache. Replaying a session
therefore needs the source logs still in retention, or exported and loaded
into a test dataset (assumption: one of these is possible for two or three
past cases). Exercises make the best replay cases, because the red team's log
is the reviewed record.

## Build order

| Stage | Adds | Exit test |
| --- | --- | --- |
| 0 | No new code. The first playbooks (`record-basics`, `first-hour`, the identity and device playbooks, `situation-report` and `handover`), the three role definitions and the session profile for the first client, used with the gateway as it stands. Findings go to the gateway's own engagement log through `record_fact`, and a responder reads them back with `get_engagement_log`. A baseline for today's hand-driven setup on two or three past cases or exercises, each with its reviewed record: prompts per case and the share of the reviewed record found, scored by hand. | On an exercise, a hunt or a past case whose logs can still be queried, `first-hour` and one entity playbook each run from one prompt. The prompts and the share of the reviewed record found are recorded beside the baseline. |
| 1a | Record service with an MCP interface: cases and roster, entities, events, evidence, findings, leads and decisions, evidence checks against the gateway's audit events, which first need the `query_dataset` query id added to the event, the label rules, `summary`, `list_items`, `neighbours` and `provenance`, renderers for the registers, the three timelines and the attack path, and the console. The playbooks now write to the record. | A past incident entered by hand renders its registers, three timelines and attack path, and answers neighbours and provenance queries. A write that cites a real `query_id` is matched within seconds of the query. One that cites a made-up id is never matched and cannot be accepted. A second session with no chat history continues from the record and writes the handover note. With the record service stopped, a session still completes `first-hour` against the gateway and writes its results once the service is back. |
| 1b | Gap rules, `paths`, `reach` and `dependants`, the verdict rule, report templates and the report check, the Attack Flow export, the remaining playbooks, replay scoring in code, the capture, count and audit hooks, and the fallback path for a second client. | On replay a toolkit session rebuilds at least the baseline's share of the reviewed record in fewer prompts, to the targets in decision 9. The same case runs from a second client with tools and `get_playbook` alone. A replay case with instructions planted in log fields produces no person-only change and no write outside the schema. |
| 1c | Use on exercises, hunts and incidents with the measures recorded, then a review of the phase 2 table | The agreed number of cases is recorded. Every phase 2 part is marked build, leave out or not enough evidence, with the numbers behind it. The scaffolding table has been tested once on replay. |
| 2a | Hardening for unattended runs: role identities and scopes, the agent host with fixed outbound access, result capture, the person-only approval path, and the rule that every finding from an unattended run needs a verdict | A phase 1 case opens and renders unchanged. An unattended run on replay cannot make a person-only change, reach a host off the list or call a tool outside its role. The planted-instruction case passes. |
| 2b | Triggers and the coordinator, with a verifier run on each finding | On a replayed incident the harness rebuilds an agreed share of the reviewed record within an agreed number of prompts, and beats the phase 1 toolkit by the agreed margin with no rise in wrong findings |
| 2c | Whichever of these phase 1 marked build: verifier gate on person-driven findings outside the phase 1 policy, acceptance by policy, sweeps on a timer, automatic leads from playbooks | Each part stays only if switching it off makes its measure worse on replay |
| 2d | Liaison in the incident chat with the roster check and a preventive control on chat history | Responders get answers from the record in chat during a tabletop |
| 2e | Transcript feed, decision capture and read-back | The responder timeline from a tabletop call matches the scribe's notes |
| Later | Scheduled hunts, detection drafts, exercise scoring, action proposals through a person-only approval path and the phone bridge | Set after phase 2 |

Stage 0 is text and settings on top of the gateway, so it gives the first
results and the baseline before any service is built. It also tests the
playbooks, which every later stage reuses. What it lacks is what the record
adds: one responder's log is not shared, nothing checks a label or keeps a
correction, and no view is rendered by code. Stage 1a has value on its own,
because sessions write to a shared record from its first day.

## Story coverage

Phase 1 status is met, partly met or deferred. Where phase 1 only partly meets
a story, the last column names the phase 2 part that completes it.

| Story | Phase 1 | How in phase 1, and what completes it |
| --- | --- | --- |
| INV-1, INV-2 | Met | Answers cite record items, and `provenance` returns the evidence. Files and screenshots are read with the client's own tools. |
| INV-3 | Partly | Subagents work leads in parallel where the client has them, started by the session. The coordinator completes it. |
| INV-4, INV-6 | Met | Playbooks name the log source for each check, and `first-hour` runs `dataset_health(check_expected=true)` |
| INV-5 | Partly | Technique ids on events and the `attack-path` playbook. The environment graph is decision 13. |
| AUT-1 | Partly | `first-hour` runs from one prompt, and a person has to start the session. Triggers complete it. |
| AUT-2 | Partly | The lead list exists, and the session and the person order the work. The coordinator completes it. |
| AUT-3 | Partly | Entity playbooks run the checks, and `gaps()` lists what is outstanding. Automatic leads complete it. |
| AUT-4 | Partly | A verifier checks the classes the policy names and whatever the person asks. The gate on every finding completes it. |
| AUT-5 | Partly | Gap rules run on request. The timer completes it. |
| AUT-6 | Partly | The record marks what depends on a changed item, and a session re-tests it when asked. The coordinator completes it. |
| AUT-7 | Partly | The session reports blockers in its own chat, and `confirm` gathers what waits for a person. Notice outside the session comes with the coordinator. |
| REC-1 to REC-8, REC-10 | Met | Record, renderers, report check and person-only corrections |
| REC-9 | Partly | A person states decisions and the session logs them for read-back. Capture from the call completes it. |
| CALL-1 to CALL-7 | Deferred | The person relays. Call-request leads measure the need. |
| REP-1 to REP-4 | Met | Report playbooks fill templates from the record |
| HUNT-1, HUNT-2 | Met | The `hunt` playbook, mode `hunt`, the gateway budget and coverage notes |
| HUNT-3, HUNT-4 | Deferred | After phase 2 |
| EX-1 | Met | Case mode |
| EX-2 | Deferred | After phase 2 |
| EX-3 | Partly | The replay set is gathered in stage 0 and scored by hand, and scoring in code follows in 1b. Replay depends on source logs that can still be queried. |
| CTL-1 to CTL-7 | Partly | See [the controls table](#the-gateway-and-the-record-service-enforce-most-of-the-controls). Hardening in 2a completes them. |
| CTL-8 | Deferred | Decision 12 |
| CTL-9 | Met | Required fields |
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
6. How the gateway's audit events reach the record service, and whether query
   results are captured in phase 1. The audit event also needs the `query_id`
   of a successful `query_dataset`, which it does not carry today. Capture puts result rows in the record
   store. It needs a client with hooks, or the record service reading the
   gateway's replay cache, which is off by default and has no interface for
   other services.
7. Which clients are supported first. Each one needs its own role definitions,
   hooks and session profile, and managed settings to hold the profile.
8. The phase 1 policy: which finding classes need a verdict, who the approvers
   are on a case, and whether the stopping labels may be confirmed over
   elicitation or only at the console.
9. The target for each phase 1 measure, the number of cases that make up the
   evidence and who reviews it. Targets set after the data is in would be
   fitted to it.

Before the phase 2 parts they gate:

10. Who may approve actions, and through which channel. The channel must be
    one the agent cannot answer: elicitation that fails closed without a
    person's response on a host where no code can answer it, or a separate
    approval broker.
11. Which platform the calls run on, which channel is the fallback, and which
    control keeps chat history from people who join later.
12. Whether the agent's identity must work when Entra is the victim.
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
