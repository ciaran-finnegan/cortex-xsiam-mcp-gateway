# Blue Team Agent: Landscape

What exists that covers the [requirements](REQUIREMENTS.md), checked on
5 December 2026. The [design](DESIGN.md) builds on this.

Product capability claims are from vendor pages unless marked otherwise. No
independent test of any product in a major incident was found. Items marked
"not opened" come from search results whose pages were not read.

## Findings

- No product found keeps the incident record the stories describe: an entity
  register with status labels, separate attacker and responder timelines,
  attack paths and interim reports from one source.
- Call participants exist for service outages (incident.io, Rootly, PagerDuty,
  NeuBird). None was found for security incidents.
- The best published scores are 0.61 on investigation questions and 40% of
  attack-chain steps recovered. In one study, text planted in logs steered an
  undefended agent in 96% of attempts.
- The parts exist: this gateway, the Claude Agent SDK, the DFIR-IRIS data
  model, the STIX incident extension, Attack Flow, Teams chat agents and a
  preview transcript feed.

## Platform agents stop at a case summary

| Product | Does | Incident record | Call or chat |
| --- | --- | --- | --- |
| Cortex AgentiX and XSIAM 4.0 (November 2026) | System and custom agents plan and run commands, playbooks and scripts. Analysts dispatch agents to cases once or on a schedule, and findings go into case history. Sensitive actions wait for approval. | AI case summary. No entity register, attacker and responder timelines, attack path or interim report described. | Agents can be driven from Slack. Nothing on calls. |
| Official Cortex MCP server | Self-hosted, read-only built-in tools (`get_cases`, `get_issues`, `get_assets`, `get_filtered_endpoints`, `get_assessment_profile_results`). Labelled beta in November 2025, with no later status found. Bound by tenant API quota. | None | None |
| Microsoft Perception Attack Investigation Agent (Perception reached general availability on 17 November 2026) | Rebuilds the attack timeline, names what was compromised and recommends containment across endpoint, identity, email, Active Directory and cloud. Third-party signals are limited to Okta, AWS and Salesforce. | Timeline and compromised assets inside the Microsoft portal | None found |
| Google SecOps Triage and Investigation agent | Alert-scoped verdict, confidence, summary, process tree and next steps. SIEM-ingested data only, with a 20-minute cap. | Per alert | None |
| CrowdStrike (announced 2 September 2026) | Parallel cross-domain agent investigations with a verdict, visible reasoning and staged response. Availability not stated. | None described | None |
| SentinelOne Purple AI Agentic Investigation (not opened) | Self-started investigations with a verdict and an evidence chain | Per alert | None |
| Splunk Enterprise Security 8.7 | Six agents. The AI SOC analyst is cloud-only and enabled on request. Agents can write investigation notes and reports. | Notes and reports | None |
| Elastic Attack Discovery (not opened) | Correlates alerts into attack narratives, with an agent builder and a threat hunting agent | Narrative per attack | None |

Platform agents favour their own telemetry. This gateway is a fork of the
official Cortex MCP server and adds what that server lacks for an external
agent: typed XQL queries, caller identity, tool and dataset policy, a cost
guard and audit.

Sources:
[Cortex agentic AI](https://cortex-docs.paloaltonetworks.com/cortex-xsiam/learn-about-cortex-xsiam/agentic-ai-in-cortex-xsiam),
[XSIAM 4.0](https://www.paloaltonetworks.com/blog/security-operations/cortex-xsiam-4-0-ai-knows-your-enterprise/),
[Cortex MCP server](https://cortex-docs.paloaltonetworks.com/cortex-xsiam/configure-cortex-xsiam/cortex-mcp-server/use-the-cortex-mcp-server),
[Microsoft at Ignite 2026](https://techcommunity.microsoft.com/blog/perception-blog/whats-new-with-microsoft-perception-at-ignite-2026/4571834),
[Google triage agent](https://docs.cloud.google.com/chronicle/docs/secops/triage-agent),
[CrowdStrike](https://www.crowdstrike.com/en-us/press-releases/crowdstrike-unveils-next-evolution-of-the-agentic-soc/),
[Splunk ES 8.7](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.7/ai-assistant-in-security-and-agentic-capabilities).

## Startups added hunting in 2026 and still skip major incidents

| Group | Products | Covers |
| --- | --- | --- |
| Alert triage with hunting added | Dropzone AI Threat Hunter (general availability July 2026, 270 hunt packs, report output), 7AI, Prophet Security, Simbian, Conifers, Exaforce | HUNT-1 and part of HUNT-3. Custom hypotheses were still planned at Dropzone. |
| Triage, investigation and response | Torq, Legion, Radiant Security, Intezer | Alert-level work |
| Incident response and forensics | Asymmetric Security, Strand Intelligence, Cydelphi | Small entrants. Timeline and report claims are vendor-only and were not opened. |

None was found joining a live security call.

Sources:
[Dropzone Threat Hunter](https://www.helpnetsecurity.com/2026/07/30/dropzone-ai-threat-hunter/),
[7AI](https://blog.7ai.com/threat-hunt-skills-launch),
[Simbian](https://www.helpnetsecurity.com/2026/08/03/simbian-ai-threat-hunt-agent/),
[AI SOC market survey](https://softwareanalyst.substack.com/p/ai-soc-technoscope-series-the-ai).

## Call participants exist only for reliability incidents

| Product | On the call |
| --- | --- |
| incident.io Scribe | Joins Zoom, Meet and Webex, transcribes, keeps a running summary and posts decisions to the channel. `@incident` answers questions and assembles timelines in chat. |
| Rootly Scribe | Joins Meet, Zoom, Teams and Webex. People ask `@Rootly` in Slack for call context. |
| PagerDuty Scribe Agent | Live transcript and a post-call summary with action items |
| NeuBird Incident Command (30 November 2026) | Joins as an investigator: takes spoken direction, queries telemetry and reports findings under suggest, recommend and act gates. Vendor claims, reported in trade press. |

All four are built for service outages. None handles forensic evidence,
entity status or an attacker timeline. The pattern in CALL-1 to CALL-4 is in
production use for outages.

Sources:
[incident.io Scribe](https://docs.incident.io/ai/scribe),
[Rootly](https://rootly.com/changelog/keep-scribe-on-every-incident-call),
[PagerDuty](https://docs.pagerduty.com/ai-automation/advance/scribe-agent),
[NeuBird](https://www.techzine.eu/blogs/security/146170/neubird-puts-an-ai-incident-commander-in-the-production-war-room/).

## The best published scores are 0.61 on questions and 40% of attack steps

| Study | Result |
| --- | --- |
| [ExCyTIn-Bench](https://arxiv.org/abs/2507.14201) | 7,542 investigation questions over 57 Sentinel tables. Best reward 0.606. |
| [DiagChain](https://arxiv.org/abs/2608.03591) | The best configuration recovers 39.6% of 849 attack-chain steps. Ordering evidence is the bottleneck. |
| [CyberSOCEval](https://arxiv.org/abs/2509.20166) | Models are far from saturating it, and reasoning modes help less than in coding. |
| [Elastic agentic SOC benchmark](https://www.elastic.co/security-labs/llm-benchmarking-agentic-soc) | Models state verdicts without calling the tool that would verify them. Elastic grades the trace and caps unsupported answers. |
| [Poisoning the Watchtower](https://arxiv.org/abs/2605.24421) | Instructions planted in logs succeed 96% of the time against undefended summarisation and 38% with constrained output. |
| [LogJack](https://arxiv.org/abs/2604.15368) | Injected command execution ranges from 0% to 86% by model. Cloud guardrails caught at most 1 of 32 payloads. |

[Slack's security team](https://slack.engineering/streamlining-security-investigations-with-agents/)
describes a director, expert and critic design in which a critic scores each
finding against its tool evidence, and only credible findings enter the
timeline.

This matches the experience of driving the agent by hand, where findings arrive
fast and need checking.

## Open-source agents are young, and what they offer is patterns

| Project | Licence and state | Worth taking | Gaps |
| --- | --- | --- | --- |
| [Vigil](https://github.com/Vigil-SOC/vigil) | Apache-2.0, v1.2.0 on 27 November 2026, vendor-sponsored | Closest in shape: triage, hunt and forensics agents built on MCP, Markdown workflow playbooks and a Claude Code plugin | Young. Some integrations were never tested live. |
| [Valhuntir](https://github.com/AppliedIR/Valhuntir) | MIT, one lead author | AI findings and timeline events start as drafts and need a signed examiner approval. Evidence is hashed and every step is logged. | Built for disk forensics on SIFT. It does not constrain the AI client. |
| [Timesketch](https://github.com/google/timesketch) | Apache-2.0, release October 2026 | Mature timeline interface. Its investigation view accepts a pluggable log analyser agent that returns findings and questions, and it has an MCP server. | Forensic event timelines only, with no entity state. LLM features are experimental. |
| [Tracecat](https://github.com/TracecatHQ/tracecat) | AGPL-3.0 with an enterprise directory, v1.5.2 on 20 November 2026 | Workflow engine, agents with MCP and skills, and cases | AGPL. Approval steps are in the enterprise edition. |
| [Agentic-DFIR](https://github.com/Juwon1405/agentic-dfir) | MIT, small | Typed read-only tools, a hash-chained audit log and findings that cite tool-call ids | Reference only |
| [AiSOC](https://github.com/beenuar/AiSOC) | AGPL-3.0 since 30 November 2026 | Investigation ledger and OCSF evidence export | 24 major versions in seven months and self-reported benchmarks |
| [Anthropic-Cybersecurity-Skills](https://github.com/mukul975/Anthropic-Cybersecurity-Skills) | Apache-2.0, a community project that is not Anthropic's | 817 skills, including incident response, forensics and hunting, as source material for entity playbooks | Quality not vetted |

CAI was archived in August 2026 and was offensive-first. Sec-Gemini is a hosted
Google service for trusted testers and is not open source.

## Vendors are moving to hosted MCP servers

| Source | Server | Notes |
| --- | --- | --- |
| Cortex XSIAM | This gateway. The official server is a download in beta. | Typed XQL, policy, cost guard and audit are here only |
| AWS | [awslabs/mcp](https://github.com/awslabs/mcp) `cloudtrail-mcp-server`, Apache-2.0 | Event lookup and CloudTrail Lake SQL |
| Entra and Microsoft 365 | Microsoft-hosted Entra and Graph endpoint, and a hosted Sentinel MCP server | Hosted only. The Graph endpoint now has write tools. |
| Okta | [okta/okta-mcp-server](https://github.com/okta/okta-mcp-server), Apache-2.0 | System log read. Writes need confirmation. |
| ServiceNow | Native platform MCP (not opened), and [echelon-ai-labs/servicenow-mcp](https://github.com/echelon-ai-labs/servicenow-mcp), MIT | The community server covers ITSM incidents only |
| Threat intelligence | [MISP/misp-mcp](https://github.com/MISP/misp-mcp) (AGPL-3.0, official, read-only) and [VirusTotal/virustotal-mcp](https://github.com/VirusTotal/virustotal-mcp) (Apache-2.0, official) | OpenCTI has community servers only |
| Forensics | [socfortress/velociraptor-mcp-server](https://github.com/socfortress/velociraptor-mcp-server) (AGPL-3.0, read-only flag) and [timesketch-mcp-server](https://github.com/timesketch/timesketch-mcp-server) (Apache-2.0) | |
| Attack paths | [mwnickerson/bloodhound_mcp](https://github.com/mwnickerson/bloodhound_mcp), GPL-3.0 | Community project |
| Other platforms | [google/mcp-security](https://github.com/google/mcp-security) (Apache-2.0), [CrowdStrike/falcon-mcp](https://github.com/CrowdStrike/falcon-mcp) (MIT, maintenance mode, read-only flag), Splunk (official, closed source), Elastic (deprecated for a hosted endpoint) | |

Logs that XSIAM already ingests, such as CloudTrail and Entra sign-ins, are
reached through this gateway under one policy and one audit trail. A direct
server is needed only for state that XSIAM does not hold, such as current IAM
policy or mailbox rules. Each added server is another credential to protect
and another audit trail to collect.

## No open case tool has the full record model, and DFIR-IRIS is closest

| Tool | State | Model | Gap |
| --- | --- | --- | --- |
| [DFIR-IRIS](https://github.com/dfir-iris/iris-web) | LGPL-3.0, v2.4.29 in August 2026, v3 in beta | Assets with a compromise status (to be determined, compromised, not compromised, unknown), a separate analysis status and custom attributes. IOCs. Timeline events linked to assets and IOCs. Tasks, evidence, REST API and Python client. | One timeline. Containment labels and a responder track need a custom attribute and an event category. No finding states, verdicts or lead queue. |
| [OpenCTI](https://github.com/OpenCTI-Platform/opencti) | Apache-2.0 community edition | Incident response cases and tasks on a STIX graph | No asset status or responder timeline. Playbooks and AI are in the enterprise edition. |
| Timesketch | See above | Events | No entity state |
| [Aurora Incident Response](https://github.com/cyb3rfox/Aurora-Incident-Response) | Apache-2.0, last commit October 2022 | Lateral movement views worth copying | Desktop application with no API |
| TheHive | Archived on 26 October 2026. Version 5 is commercial. | | No longer open source |
| Catalyst | Archived on 18 July 2026 | | |

## Environment graph tools map possible paths, and none holds an incident

These tools graph what an identity or asset could reach. The incident record
graphs what the attacker did. The design keeps the two apart and treats an
environment graph as an optional read-only source.

| Tool | Does | State |
| --- | --- | --- |
| [BloodHound Community Edition](https://specterops.io/bloodhound-community-edition/) (not opened) | Attack paths through Active Directory and Entra ID. OpenGraph, added in v8.0 in July 2025, extends the graph to other systems such as GitHub, Snowflake and Microsoft SQL Server. | Open source from SpecterOps. Licence and database were not checked. |
| [Cartography](https://github.com/cartography-cncf/cartography) (not opened) | Loads infrastructure assets and their relationships into a Neo4j graph from AWS, GCP, Azure, Kubernetes, GitHub, Okta, Entra ID, CrowdStrike and other platforms | CNCF sandbox project since 23 August 2024. Licence was not checked. |

## Standards cover export, and the STIX incident extension has both timelines

| Standard | Use here | State |
| --- | --- | --- |
| [STIX 2.1 incident extension](https://github.com/oasis-open/cti-stix-common-objects) | Separates Event (what happened) from Task (what defenders did), with impact and investigation status. It has no per-asset status. | Draft, March 2025. The Python `stix2` library was not checked. |
| [MITRE Attack Flow](https://github.com/center-for-threat-informed-defense/attack-flow) | Attack path as a machine-readable flow of ATT&CK actions, with a self-hostable builder | Apache-2.0, v4.1.0 in October 2026. The best-maintained attack path tooling found. |
| [OCSF](https://github.com/ocsf/ocsf-schema) | Normalised events and evidence export | Apache-2.0, v1.10.0 |
| [D3FEND](https://d3fend.mitre.org) | Mapping countermeasures to techniques in the review | Its CAD tool imports STIX 2.1 |
| CACAO 2.0 | Machine-readable playbooks | Small community |
| [VERIS](https://github.com/vz-risk/veris) | Classifying the incident in the review | Timelines are deferred to a planned 2.0 |

## The Claude Agent SDK, self-hosted, keeps tools and state on your host

| Option | Fits | Limits |
| --- | --- | --- |
| Claude Code by hand | Today's setup | A person drives each step |
| [Claude Code headless and scheduled tasks](https://code.claude.com/docs/en/headless.md) | Scheduled hunts and scripted runs. Triggers by schedule, API call or GitHub event. | Scheduled tasks are a research preview and are not built for multi-agent state lasting hours |
| [Claude Agent SDK](https://code.claude.com/docs/en/agent-sdk/overview.md), self-hosted | The Claude Code harness as a library: subagents, hooks that can block a tool call, permissions, MCP, sessions and JSON-schema output. Runs on a host you control beside the gateway. | You operate it. Session files are local, so crash recovery needs your own state store. Model requests leave the host for Anthropic or the configured provider, so that endpoint's retention terms need separate approval. |
| [Claude Managed Agents](https://platform.claude.com/docs/en/managed-agents/overview.md) (beta) | Hosted sessions, parallel subagents with their own context, memory stores, webhooks and scheduled deployments | Not eligible for zero data retention, and transcripts persist until deleted. Private-network MCP uses tunnels in research preview. |
| [Claude in Slack](https://claude.com/docs/claude-tag/overview.md) | People address Claude in a channel, with admin-set connections and an audit trail | Slack only. Binding to a custom agent or MCP server was not confirmed. No Teams equivalent was found. |

No real-time speech API from Anthropic was found, so spoken replies need
separate speech-to-text and text-to-speech.

[Anthropic's guidance on untrusted tool content](https://platform.claude.com/docs/en/test-and-evaluate/strengthen-guardrails/mitigate-jailbreaks.md)
is to keep it in tool results, state in the system prompt that it is data,
give least-privilege access and screen tool output.

## Teams delivers chat now and a transcript feed in preview

| Option | Gives | Limits |
| --- | --- | --- |
| [Teams SDK chat agent](https://learn.microsoft.com/en-us/microsoftteams/platform/apps-in-teams-meetings/build-extensible-conversation-for-meeting-chat) with [resource-specific consent](https://learn.microsoft.com/en-us/microsoftteams/platform/graph-api/rsc/resource-specific-consent) | Reads every message in a meeting chat or channel where it is installed, replies and posts unprompted. The organiser consents at install with no tenant-wide admin consent, provided tenant policy allows the custom app and resource-specific consent. Both can be switched off or limited to pre-approved apps, so this has to be arranged before an incident. | Chat only. It never receives other bots' messages, and anonymous participants cannot invoke it. |
| [Work IQ real-time transcripts](https://learn.microsoft.com/en-us/microsoft-365/copilot/extensibility/work-iq/real-time-transcripts) (public preview, updated 24 November 2026) | Speaker-named transcript segments to any MCP client. Microsoft lists an incident-bridge assistant as a use. | Delegated to a signed-in user who has joined. Transcription must already be running. Lag of 15 seconds to 1 minute. Needs admin enablement and usage-based billing. |
| [Graph calling bot](https://learn.microsoft.com/en-us/microsoftteams/platform/bots/calls-and-meetings/registering-calling-bot) with application-hosted media | Raw audio in and out | C# on Windows Server in Azure, still a developer preview, with admin consent for call and media permissions |
| [Zoom RTMS](https://developers.zoom.us/docs/rtms/meetings/) | Audio, video and transcript over WebSocket without a bot | Host approves and participants see a disclosure. Inbound media only. |
| Google Meet Media API | | [Shuts down on 15 January 2027](https://developers.google.com/workspace/meet/docs/release-notes) |
| [Recall.ai](https://docs.recall.ai/docs/bot-real-time-transcription) (hosted) | A bot joins Teams through the lobby, returns utterances in 1 to 3 seconds and posts to meeting chat. Has a zero-retention mode. | A third party processes the audio, and its own transcription for non-EU regions runs in the US. No self-hosting found. |
| [joinly](https://github.com/joinly-ai/joinly) (MIT) and [Vexa](https://github.com/Vexa-ai/vexa) (Apache-2.0), self-hosted | Browser-based bots with live transcript. joinly exposes transcript, speak and chat as MCP tools and can run local speech models. | joinly's MCP endpoint is unauthenticated. Vexa has no encryption at rest yet. |

Graph transcript APIs return transcripts only after the meeting. Attendee is
under the Elastic License 2.0, which is source-available.

Anthropic has no speech API. [Pipecat](https://docs.pipecat.ai/api-reference/server/services/llm/anthropic)
(BSD-2) and [LiveKit Agents](https://docs.livekit.io/agents/models/pipelines)
(Apache-2.0) wrap Claude with separate speech-to-text and text-to-speech, and
both can dial a phone bridge over SIP. Anthropic's
[cookbook](https://platform.claude.com/cookbook/third-party-elevenlabs-low-latency-stt-claude-tts)
measured 0.54 s for speech-to-text, 0.71 s to Claude's first token and 0.39 s
to the first audio chunk.

## Attackers read response chat and join response calls

[CISA advisory AA23-320A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a)
reports that Scattered Spider actors search Slack, Teams and Exchange for
response discussion and "frequently join incident remediation and response
calls". CISA's earlier incident response guidance (AA20-245A) advises holding
communications out of band.

An agent that lives in the collaboration tenant fails with the tenant. Its
transcript and record are targets, and Teams stores transcripts in OneDrive and
SharePoint. Anyone who can speak or type in the call can try to steer it, so it
takes requests only from authenticated senders on the roster and holds
read-only tools.

A phone bridge is the out-of-band option that an agent can join, through
Pipecat or LiveKit over SIP. Callers on a bridge are not authenticated the way
chat senders are, and a spoken answer reaches everyone on the line. On a bridge
the agent should speak incident data only when each caller has been verified
against the roster, for example with a personal PIN. Otherwise it should
acknowledge aloud and answer a verified requester over an authenticated
channel, and a caller who is not verified gets no incident data. A standby
tenant needs the application registered and consented before the incident. No
bot API was found for Slack huddles or Signal calls.
