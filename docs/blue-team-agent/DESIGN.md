# Blue Team Agent: Design

Draft for review. It answers the [requirements](REQUIREMENTS.md) with what the
[landscape](LANDSCAPE.md) found. Story ids in brackets point back to the
requirements.

## Recommendation

Build a small harness around an incident record. Short-lived agents read and
write the record through a typed service, code renders every timeline, diagram
and report from it, and people correct and approve in the same place.

Reuse this gateway for XSIAM access, the Claude Agent SDK on a host you control
for the agents, and a Teams chat agent for the first step onto the call. Build
the record service, the lead queue, the verifier step, the entity playbooks,
the renderers and a replay test set. The gateway needs no code change for
phase 1.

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

## The record holds the state and agents are short-lived

Driven by hand, the state of an investigation sits in a chat context and in
files a person asked for. A long incident outgrows one context, parallel agents
cannot see each other's findings, and a diagram drawn at 10:00 is wrong by
14:00.

Here every agent run starts from a brief built from the record and writes
typed results back. An investigator stores each piece of evidence as it is
collected, so a crash costs only the unfinished reasoning on one lead. The lead
reopens and the next run starts from the stored evidence (CTL-7). No run lasts
long enough to need its context compacted.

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
  }
  LEAD {
    string question
    string origin "playbook, finding, sweep, call or person"
    int priority
    string state "open, working, answered or dead end"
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
    string kind "query result, file, screenshot or transcript"
    string source_tool
    string query_id
    string sha256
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
- Attacker events come from accepted findings. A responder event can also come
  straight from the call: it cites the transcript or chat line as evidence,
  starts as proposed and is confirmed by the incident lead at read-back
  (CALL-3). Decisions are captured the same way and record their source.
- A `led to` link joins an attacker event to the next step it made possible.
  It is an inference, so it is filed as a finding and checked like any other.
  The record service refuses a link that runs backwards in time.
- A person can write an event, relationship, link or label change directly
  with a reason, so the link to a finding is optional (REC-10).
- Credentials and data stores are entity types, so the credentials and data
  registers (REC-3, REC-4) are filtered views with extra fields for rotation
  state, volume and classification.
- Evidence is stored once with its hash and collection time and cited by id
  (CTL-5). For XSIAM the id is the gateway's `query_id`. The gateway's
  `record_fact` already refuses a fact whose query the engagement did not run,
  and the record service applies the same rule to every finding.
- `mode` keeps exercises apart from incidents (EX-1).
- Exports are a STIX 2.1 bundle and an Attack Flow file. The Attack Flow file
  is built from the `led to` links.

## The record is a graph, read through typed tools

The schema above is a graph stored in tables. Four graphs overlap in it, and
an edge holds only for its time window.

| Graph | Nodes and edges | Answers |
| --- | --- | --- |
| Entity | Entities joined by relationships | Where the attacker has been and what each identity or credential touched |
| Provenance | Evidence, findings and verdicts, and the events, relationships, links and labels accepted from them | Why the record says something, and what falls if a piece of evidence is withdrawn |
| Cause | Attacker events joined by `led to` links | The attack path in order |
| Work | Leads, and the findings and new leads they produce | What has been asked, by whom and what is still open |

Agents read these through typed tools on the record service and get no query
language. The gateway takes the same line for XSIAM: agents send typed plans
and raw XQL is limited to privileged groups. Each tool caps hops and result
size, so an attacker who floods the record with entities cannot flood an
agent's context. Each call is audited against the case, and returned fields
are marked as untrusted data, because entity names and summaries began as log
content (CTL-2, CTL-3). A role's read scope applies to these tools as it does
to any other read, and a liaison session gets them over its disclosure view
only.

| Tool | Returns | Used for | Stories |
| --- | --- | --- | --- |
| `neighbours(entity, hops, window)` | Entities, relationships and events within a set number of hops in a time window | The brief for an investigator, which holds the part of the record around its lead in place of the whole record | INV-3, CTL-7, CALL-2 |
| `paths(from, to, window)` | Paths between two entities in which each hop starts no earlier than the one before | Lateral movement questions and the attack path view | INV-5, REC-7 |
| `reach(entity, after)` | Everything touched from an entity or credential after a given time | The blast radius of an exposed credential or data store | REC-3, REC-4 |
| `provenance(item)` | The findings, verdicts and evidence under an event, relationship, link or label | The basis of an answer | INV-1, REC-8 |
| `dependants(item)` | Every finding, event, relationship, link and label that rests on a piece of evidence or a finding | Re-testing after a retraction or a new indicator | AUT-6 |
| `gaps()` | Hits against the [sweep rules](#a-finding-is-checked-before-people-see-it) | Leads for what was missed | AUT-5 |

Relationships and `led to` links enter the graph only from an accepted finding
or a person. No model builds the graph from free text. Vector search is not
the retrieval path, because incident questions name an exact entity and time.

The record stays in one relational store. Its nodes are entities, events,
findings and evidence items, with no node per log row, so one incident is
expected to stay in the thousands of nodes (assumption). At that size
recursive queries or an in-memory graph per case answer these tools without a
graph database. Tables give constraints, append-only history and corrections
that persist (REC-10). A second store would have to be secured and kept in
step with the first.

A graph engine is worth its cost in two cases, and neither is in phase 1. One
is linking entities and technique chains across incidents, hunts and
exercises. The other is an environment graph of possible paths: who can reach
what in Entra, Active Directory and AWS, which BloodHound and Cartography
build. Set against the path the attacker took, it shows the likely next steps
(INV-5). It is also a map of attack paths through the estate, so it needs the
same protection as the record (decision 8).

## Five roles, each with the least it needs

| Role | Starts when | Reads | May write | Tools |
| --- | --- | --- | --- | --- |
| Coordinator | A trigger fires, a finding lands or a timer ticks | Record summary | Leads and their priority | Record only |
| Investigator | A lead is assigned | One lead and the part of the record around its entities, from `neighbours` | Proposed findings, evidence, new entities, the labels `suspected` and `needs investigation` | Gateway, other read-only source servers, file reader, record |
| Verifier | A finding is proposed | The claim and its cited evidence, without the investigator's reasoning | Verdicts | Same read-only sources, record |
| Liaison | A call or channel opens | Transcript, chat, the record's disclosure view | Leads, proposed responder events and decisions, chat replies | Record, chat post |
| Reporter | A report is requested or scheduled | Record | Narrative text in report slots | Record only |

The coordinator is a code loop with a planning step. It takes the
highest-priority open leads, starts one investigator for each, sends each
finding to a verifier and calls a planner model to add and rank leads when
findings land (AUT-2, INV-3).

XSIAM limits what parallel agents gain. The gateway runs at most four XQL
queries at once and XSIAM charges every query to a daily compute budget, so
extra investigators add reasoning in parallel and no query throughput. The
coordinator sizes the pool to the query ceiling and spends against the case
budget the gateway already tracks (CTL-4).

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
- Replies are capped in size, logged against the case and can go only to the
  incident channel or the requester.
- The liaison holds no source tools.

No role in phases 1 and 2 holds a tool that changes a system (CTL-1, CTL-3).

## A finding is checked before people see it

```mermaid
stateDiagram-v2
  [*] --> Proposed: investigator files a claim with evidence
  Proposed --> Verified: verifier cannot refute it
  Proposed --> Disputed: verifier finds a conflict or a gap
  Disputed --> Proposed: investigator revises
  Disputed --> Retracted: claim does not hold
  Verified --> Accepted: automatic for low-stakes items, a person for the rest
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

A verifier cannot find what nobody looked for, so code sweeps the record on a
timer and opens a lead for each hit (AUT-5, AUT-6):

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
and label that rests on it for re-test (AUT-6).

A lead closes as answered or dead end only with a coverage note: the datasets,
windows and entities searched (HUNT-2, CTL-9, INV-6).

Agents may set `suspected` and `needs investigation` alone, and `compromised`
once a verifier agrees. `contained`, `recovered`, `cleared` and `not relevant`
need a person, because each one stops work on the entity. The agent proposes
them with evidence (REC-2, REC-10).

The best published scores are 0.61 on investigation questions and 40% of
attack-chain steps recovered. The design assumes misses, logs each human
correction as one (LRN-2) and scores every change to the agent against
replayed incidents (EX-3).

## Each prompt used today maps to a mechanism

| Prompt today | Mechanism | Stories |
| --- | --- | --- |
| "Start on this case" | A trigger starts the first-hour plan: scope, log health, entity resolution, first timeline | AUT-1 |
| "What about this host or account" | Each new entity opens the standard leads for its type from an entity playbook | AUT-2, AUT-3 |
| "Check again" | The verifier before reporting and the sweeps on a timer | AUT-4, AUT-5 |
| "There is a new indicator, redo it" | A record change re-opens the findings that depend on it, found by walking the provenance links | AUT-6 |
| "Run these in parallel" | The coordinator runs one investigator per lead | INV-3 |
| "Update the timeline and the diagram" | Renderers run on every record change | REC-6, REC-7 |
| "Write the situation report" | The reporter fills the template from the record | REP-1 |
| "Someone on the call asked" | The liaison hears the request | CALL-2 |
| "Carry on from yesterday" | Every run is briefed from the record | CTL-7, REP-4 |

An entity playbook is a skill: the checks for one entity type, the log source
that would show each check and the gateway helper or query plan to run. A
compromised identity gets sign-ins, token use, MFA changes, mailbox rules,
application consents and role use. Playbooks are written from past incidents
and updated after each one (LRN-1).

## On the call the liaison answers from the record or opens a lead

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

| Step | Plumbing | Why |
| --- | --- | --- |
| 2a | Teams chat agent installed in the incident meeting chat or channel | Reads every message and replies without tenant-wide admin consent, where tenant policy allows the app and its resource-specific permissions. Messages carry the sender's authenticated identity for the roster check (CALL-6). |
| 2b | Transcript feed: Work IQ real-time transcripts, or a self-hosted meeting bot if the preview or its lag is a blocker | The lag of 15 seconds to 1 minute suits logging decisions (CALL-3). Requests still go through chat. |
| 3 | Phone bridge agent over SIP with Pipecat or LiveKit | Out of band (CALL-7). It speaks incident data only when every caller is verified against the roster. Otherwise it acknowledges aloud and answers a verified requester over an authenticated channel. A caller who is not verified gets no incident data. |

The liaison treats speech and chat as untrusted input. It logs decisions and
actions as proposed responder events and reads them back in chat for the
incident lead to confirm. It posts unprompted only for the urgent classes the
lead has agreed (CALL-5).

A sender check does not cover the audience. Before incident data is posted,
code compares the members of the chat with the roster, which needs permission
to read the chat's members. A sender who is not on the roster gets no incident
data in any channel. Where the sender is on the roster and another member is
not, the answer goes to the sender in a private chat. The incident lead is told
in both cases (CALL-6). None of this helps when an attacker reads through a
rostered account or tenant-level access, which is the case CALL-7 covers.

## Code renders every view from the record

An attack path from invented data. Colour is the status label, a dotted line
is an inference and each edge is an accepted event.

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
| Situation report, handover note, review in three versions | Templates filled from the record, with reporter narrative in marked slots | REP-1 to REP-4 |
| ATT&CK layer and Attack Flow file | Event techniques and `led to` links | INV-5 |
| Exercise scorecard | Red team log matched to events, with time to detect | EX-2 |

The reporter writes prose only. A check rejects a narrative statement that
lacks an observed or inferred mark, lacks a link to a record item with
evidence, or names an entity, time or technique the record does not hold
(REC-8).

## The gateway already enforces most of the controls

| Story | Control | Where |
| --- | --- | --- |
| CTL-1 | The agent's group has no grant for endpoint scripts or file retrieval. Other source servers get read-only credentials. Phase 3 action proposals need an approval path the agent cannot answer itself. The gateway's typed `approval` argument is not one, because an unattended agent can send it (see [approval without elicitation](../SECURITY_MODEL.md#approval-without-elicitation)). | Gateway policy, new for phase 3 |
| CTL-2 | The agent has its own service identity. The gateway audits every call with principal and case id. SDK tool hooks log every other tool call to the same collector. | Gateway, new hooks |
| CTL-3 | The gateway labels returned rows `content_trust: "untrusted_data"`. Agents return schema-bound output, the record caps and types every field, the roles are split as above and the liaison reads the record through a disclosure view. | Gateway, new |
| CTL-4 | The gateway's case budget and reserve bound query spend, and approval cannot lift either. The cost guard's approval threshold is no limit on an unattended agent, which can type the approval itself up to the daily approval cap. The coordinator caps model spend and run time per lead and per case. | Gateway, new |
| CTL-5 | The record stores each piece of evidence with hash, source and collection time | New |
| CTL-6 | The record and its evidence sit in an approved store on a host you control. Raw evidence (query results, files, screenshots and transcripts) carries a retention period set by mode when the case opens. At expiry it is deleted or archived, a legal hold suspends that and each deletion is logged. Reports pass renderer redaction rules. The periods themselves are not set here. | New, decisions 1 and 7 |
| CTL-7 | State lives in the record | New |
| CTL-8 | The agent host, the record store and one channel sit outside the corporate tenant. The gateway accepts API-key or signed-header identity when Entra is in doubt. | Decision 4 |
| CTL-9 | Confidence and the coverage note are required fields | New |

One published test of planted log text reports 96% success against undefended
summarisation and 38% with constrained output. Filters lower the rate. The
permission split limits what a successful injection can do. Through an
investigator it can write a wrong finding, which the verifier and a person
still review. Through the liaison it can post a wrong answer or one that
shares too much, bounded by the disclosure view and the roster check.

## Reuse and build

| Need | Take from | Action |
| --- | --- | --- |
| XSIAM access with policy, cost guard, audit and engagement log | This gateway | Reuse as is, with a group for the agent |
| Agent runtime, subagents, tool hooks, schema-bound output | Claude Agent SDK, self-hosted | Reuse |
| Coordinator, investigator and verifier pattern | Slack's director, expert and critic write-up, and Vigil | Copy the pattern |
| Record model | DFIR-IRIS (assets, IOCs, linked timeline) and the STIX incident extension (Event and Task) | Build a small service, borrow the model, export STIX |
| Draft findings that need approval, with hashed evidence | Valhuntir | Copy the pattern |
| Attack path format | Attack Flow and Mermaid | Reuse the formats, build the renderers |
| Graph reads over the record | Recursive queries in the record store, or an in-memory graph per case | Build as typed tools, with no graph database in phase 1 |
| Environment graph of possible paths | BloodHound Community Edition or Cartography | Decide after phase 2 (decision 8) |
| Entity playbooks | Past incidents, with community skills and Vigil workflows as source material | Write |
| Other sources | CloudTrail, Okta, MISP and VirusTotal MCP servers | Add one at a time, only for state XSIAM does not hold |
| Chat on the incident channel | Teams SDK agent | Reuse |
| Call transcript | Work IQ preview, joinly or Vexa | Trial |
| Replay tests | The gateway learner's engagement replay, scored like ExCyTIn-Bench | Build |

## Build order

| Phase | Adds | Exit test |
| --- | --- | --- |
| 1a | Record service with an MCP interface and typed graph reads, renderers, and a replay set from two or three past incidents or exercises | A past incident entered by hand renders its registers, three timelines and attack path, and answers path, reach and provenance queries |
| 1b | Coordinator, investigators, verifier, entity playbooks, first-hour plan and sweeps | On a replayed incident the agent rebuilds an agreed share of the reviewed record within an agreed number of prompts |
| 2a | Liaison in the incident chat with the roster check | Responders get answers from the record in chat during a tabletop |
| 2b | Transcript feed, decision capture and read-back | The responder timeline from a tabletop call matches the scribe's notes |
| 3 | Scheduled hunts, detection drafts, exercise scoring, action proposals through a person-only approval path and the phone bridge | Set after phase 2 |

Phase 1a has value without any agent autonomy: the hand-driven setup can write
to the record through MCP from the first day.

## Decisions needed

1. Which model deployment is approved for incident data, and on what retention
   terms. The Agent SDK keeps tools and state on your host, but every prompt
   still goes to the model endpoint. Claude Managed Agents is not eligible for
   zero data retention.
2. Whether the record service is the source of truth with a one-way mirror to
   the case tool in use, or DFIR-IRIS holds the record with custom attributes.
   This design assumes the first.
3. Which platform the calls run on and which channel is the fallback.
4. Whether the agent's identity must work when Entra is the victim.
5. Who may approve labels and actions, and through which channel. For actions
   the channel must be one the agent cannot answer: elicitation only, failing
   closed without a person's response, or a separate approval broker.
6. Where the code lives. The gateway carries the upstream Palo Alto Networks
   licence, so the record service and harness fit better in a separate
   repository as clients of the gateway.
7. How long raw evidence is kept for incidents, hunts and exercises, and who
   may place a legal hold.
8. Whether to add an environment graph of possible paths as a read-only
   source, which tool builds it and where it is kept. It maps attack paths
   through the estate, so it needs the same protection as the record.
