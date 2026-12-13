# Blue Team Agent: Requirements

Draft for review. These stories describe an agent that uses this gateway and
other read-only sources to support incident response, threat hunting and
exercises. They come from driving Claude Code and this gateway by hand through
incidents, red team exercises and hunts.

Related: [landscape](LANDSCAPE.md), [design](DESIGN.md).

## Baseline

| Capability | Today, driven by hand |
| --- | --- |
| Query XSIAM datasets, log files and screenshots, and join the results by entity and time | Works when prompted, faster than an analyst |
| Apply knowledge of AWS, Windows, Linux, Entra, SharePoint and vendor applications such as ServiceNow | Works when prompted |
| Recognise attacker tactics and techniques | Works when prompted |
| Draw attack paths and entity diagrams | Works when prompted |
| Write interim and post-incident review reports | Works when prompted |
| Run several agents on separate tasks at once | Works, with a person assigning the tasks |
| Check its own work | Makes mistakes and misses things until asked to look again |
| Decide the next step | A person directs each step |
| Hear and answer the incident call | Not available, so a person relays questions and answers (assumption) |
| Keep entities, labels, timelines and diagrams current as the incident moves | Rebuilt on request from chat sessions and files (assumption) |

The stories below keep the first six rows and close the last four.

## Roles

| Role | In the stories |
| --- | --- |
| Incident lead | Runs the response and the call, and makes the decisions |
| Responder | Investigates, contains and recovers |
| Hunter | Tests hypotheses outside an incident |
| Detection engineer | Writes, loads and retires SIEM rules |
| Exercise lead | Runs red and purple team exercises |
| Report reader | Executive, auditor, regulator or system owner who reads the outputs |
| Operator | Owns the agent, its access, its cost and its behaviour |

## Stories

The phase column is a proposal. Phase 1 needs no new interface: the agent keeps
an incident record and works with less prompting. Phase 2 puts it in the team
chat and on the call. Phase 3 adds scheduled hunting and proposals for action.

### Investigate

| ID | Who | Wants | So that | Phase |
| --- | --- | --- | --- | --- |
| INV-1 | Responder | To ask a question in plain language and get the answer with the queries and evidence behind it | Any answer can be checked in under a minute | 1 |
| INV-2 | Responder | Evidence from XSIAM datasets, log files, exports and screenshots joined by entity and time | One view covers sources that no single console shows together | 1 |
| INV-3 | Incident lead | Separate lines of enquiry (per host, identity or technique) run at the same time | The first hours cover more ground than the team could alone | 1 |
| INV-4 | Responder | The agent to say which log should record an action on a given platform, and whether that log is collected | A null result from a source that was never collected is not read as a clean result | 1 |
| INV-5 | Responder | Observed behaviour mapped to ATT&CK techniques, with the likely next steps and where to look for them | The investigation gets ahead of the attacker | 1 |
| INV-6 | Incident lead | Missing log sources, retention limits and parsing failures reported as soon as they are found | Blind spots are known while there is still time to collect another way | 1 |

### Work without prompting

| ID | Who | Wants | So that | Phase |
| --- | --- | --- | --- | --- |
| AUT-1 | Incident lead | The agent to start from a case, alert or indicator list and run a standard first-hour plan unasked: scope, log health, entity resolution and a first timeline | Work starts before the team has assembled | 1 |
| AUT-2 | Incident lead | An open list of leads and hypotheses that the agent works in priority order and adds to as findings arrive | Nobody has to think of every next question | 1 |
| AUT-3 | Responder | Each new entity to trigger the standard checks for its type. For a compromised identity: sign-ins, token use, MFA changes, mailbox rules, application consents and role use | Routine follow-ups happen every time | 1 |
| AUT-4 | Responder | Every finding challenged by a second agent that tries to disprove it before it is reported | Fewer errors reach the team and nobody has to say "check again" | 1 |
| AUT-5 | Incident lead | Regular sweeps for what was missed: untested hypotheses, entities with no checks and gaps in the timeline | Misses are found early | 1 |
| AUT-6 | Responder | Affected findings re-tested when new information arrives, such as an indicator, a containment action or a new log source | The record stays correct as the incident moves | 1 |
| AUT-7 | Incident lead | To be told when the agent is blocked or needs a decision or approval, while it carries on with other work | People are interrupted only for things that need them | 1 |

### Incident record

| ID | Who | Wants | So that | Phase |
| --- | --- | --- | --- | --- |
| REC-1 | Incident lead | One register of entities: people, identities, devices, systems, software components, SaaS and PaaS services, network infrastructure, credentials and data stores | Everyone works from the same list | 1 |
| REC-2 | Incident lead | A status label on each entity from a fixed set (suspected, compromised, contained, recovered, needs investigation, cleared, not relevant), with who changed it, when and why | The state of containment is clear at any moment | 1 |
| REC-3 | Responder | A credentials register: what was exposed or used, by whom, and whether it has been rotated or revoked | No exposed secret is left live | 1 |
| REC-4 | Incident lead | A data register: what was accessed, staged or taken, with volume, classification and confidence | Notification decisions rest on evidence | 1 |
| REC-5 | Responder | Events recorded with UTC time, actor, target, technique, confidence and source evidence | The timeline can be defended | 1 |
| REC-6 | Incident lead | Attacker, responder and combined timelines, filterable by entity | The effect of each responder action on the attacker is visible | 1 |
| REC-7 | Responder | Attack path, lateral movement and entity relationship diagrams generated from the record | Diagrams never disagree with the timeline | 1 |
| REC-8 | Report reader | Every item marked as observed or inferred and linked to its evidence | Readers can tell fact from judgement | 1 |
| REC-9 | Incident lead | A log of decisions and actions with owner, time and basis | The response can be reviewed afterwards | 1 |
| REC-10 | Responder | To correct the record by hand and have the correction stick | The agent does not overwrite what people know | 1 |
| REC-11 | Responder | One register of indicators, each with type, category, priority, confidence, source, first and last seen and a review date, and a version that shows what changed | Everyone hunts, blocks and shares from the same list | 1 |

### On the call

| ID | Who | Wants | So that | Phase |
| --- | --- | --- | --- | --- |
| CALL-1 | Incident lead | To invite the agent to an incident call or channel like any other participant | It hears requests first-hand | 2 |
| CALL-2 | Responder | To ask it a question by name and get a reply in chat: the answer if the record holds it, otherwise an acknowledgement and then the answer when ready | Nobody leaves the call to run queries | 2 |
| CALL-3 | Incident lead | Decisions, actions and owners captured from the call into the responder timeline and read back for confirmation | The responder timeline is kept without a scribe | 2 |
| CALL-4 | Incident lead | A short situation update at an agreed interval and on any material change | Late joiners catch up without stopping the call | 2 |
| CALL-5 | Incident lead | The agent to stay silent unless addressed, except for agreed classes of urgent finding | It adds no noise | 2 |
| CALL-6 | Incident lead | The agent to answer only verified responders on the incident roster, only where everyone who can see or hear the reply is on it, including people who join later, and to stop and tell the incident lead when someone who is not on it joins | An attacker who joins the call learns nothing from it | 2 |
| CALL-7 | Incident lead | The agent reachable over an out-of-band channel when the collaboration tenant may be compromised | The response does not depend on a platform the attacker may be reading | 2 |

### Reports

| ID | Who | Wants | So that | Phase |
| --- | --- | --- | --- | --- |
| REP-1 | Incident lead | An interim situation report on demand: known, unknown, in progress and decisions needed | An update takes minutes to produce | 1 |
| REP-2 | Incident lead | A post-incident review drafted from the record: timeline, root cause, what worked, gaps and actions | The review is built on evidence | 1 |
| REP-3 | Report reader | Executive, technical and regulator versions from the same record | The versions do not contradict each other | 1 |
| REP-4 | Responder | A handover note at each shift change | The next shift starts where the last one stopped | 1 |

### Hunting

| ID | Who | Wants | So that | Phase |
| --- | --- | --- | --- | --- |
| HUNT-1 | Hunter | To give a hypothesis and have the agent plan and run the hunt across datasets within a budget | A hunt finishes in hours | 1 |
| HUNT-2 | Hunter | A record of what was searched, where and over which window | A null result carries weight | 1 |
| HUNT-3 | Hunter | Hunts run on a schedule or when new threat intelligence arrives | Coverage does not depend on spare time | 3 |
| HUNT-4 | Hunter | Confirmed findings turned into draft detections and log-source gap tickets | Each hunt improves detection | 3 |
| HUNT-5 | Detection engineer | Each indicator in the register checked for alerting in the SIEM: a back-test of how often it would fire, a draft rule with an expiry where it deserves one, and hunt-only handling where it would be noisy | Indicators that matter raise an alert, and the operations team is not flooded with ones that do not | 1 |

### Exercises

| ID | Who | Wants | So that | Phase |
| --- | --- | --- | --- | --- |
| EX-1 | Exercise lead | To mark an engagement as an exercise and keep its record apart from real incidents | Exercise data stays out of incident history | 1 |
| EX-2 | Exercise lead | The red team's action log compared with what the blue side found, with time to detect for each step | Detection gaps are measured | 3 |
| EX-3 | Operator | Past incidents and exercises replayed as tests for the agent | A change to the agent is measured before the next incident | 1 |

### Control and trust

| ID | Who | Wants | So that | Phase |
| --- | --- | --- | --- | --- |
| CTL-1 | Operator | The agent read-only by default, with any change to a system needing a named person's approval for that action | It cannot make an incident worse on its own | 1 |
| CTL-2 | Operator | The agent to act under its own least-privilege identity, with every tool call audited against the case | Its activity can be reviewed like any responder's | 1 |
| CTL-3 | Operator | Log content, file content and call speech treated as untrusted data and never as instructions | Attacker-controlled text cannot steer the agent | 1 |
| CTL-4 | Operator | Limits on query quota, model spend and run time, with spend reported | Cost is bounded and visible | 1 |
| CTL-5 | Operator | Raw evidence stored with hash, source and collection time | Findings stand up to audit and legal review | 1 |
| CTL-6 | Operator | Incident data kept in approved stores, with redaction rules and retention periods for raw evidence and for the record built from it | Sensitive data does not spread or outlive its purpose | 1 |
| CTL-7 | Operator | All state held in the record, outside any agent's context | A restart, crash or handover loses no evidence or finding | 1 |
| CTL-8 | Operator | The agent's access, model path and record store independent of systems likely to be compromised | It still works when the identity provider or collaboration tenant is the victim | 2 |
| CTL-9 | Responder | The agent to state its confidence and what it has not checked | People know how far to rely on an answer | 1 |

### Learning

| ID | Who | Wants | So that | Phase |
| --- | --- | --- | --- | --- |
| LRN-1 | Operator | Queries, datasets and platform facts that worked captured as reusable playbooks after each incident | The next incident starts faster | 1 |
| LRN-2 | Operator | Every human correction and "check again" logged as a miss | Misses become checklist items and tests | 1 |

## Measures

Targets are to be set. Each measure is counted per incident or per hunt.

| Measure | Shows |
| --- | --- |
| Prompts from a person | How much direction the agent still needs |
| Findings retracted after they were reported | Error rate |
| Share of events and entities in the reviewed record that the agent found unprompted | Miss rate |
| Time from a request on the call to an answer | Usefulness in the room |
| Time from case opened to first situation report | Speed of the first hour |
| Query units and model spend | Cost |

## Out of scope

- Containment or remediation without a person's approval.
- Replacing the incident lead or making decisions on the lead's behalf.
- Offensive actions of any kind.
- Natural-language-to-XQL translation inside the gateway, which
  [AGENTS.md](../../AGENTS.md) already rules out.

## Open questions

1. Which platform the incident calls run on, and which out-of-band channel is
   the fallback.
2. Whether the record lives in a new store or in an existing case tool.
3. Which sources beyond XSIAM need direct read access, and which are reached
   only through XSIAM datasets.
4. Which model deployment is approved for incident data.
5. Who may approve an action, and whether approval differs by action type.
6. Whether the seven status labels in REC-2 are the right set.
