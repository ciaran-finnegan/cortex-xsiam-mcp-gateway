# Tools

Every tool the gateway can register, with every feature switched on. Your own list is shorter: the gateway lists only the tools your groups grant in the current engagement mode, and a tool that is switched off is not registered at all.

"Default groups" are the analyst groups that get the tool from the shipped `TOOL_ACCESS_POLICY`. Operators map their own directory groups onto these names or replace the policy, so ask whoever runs the gateway which you hold. "Off by default" means the operator must switch the feature on and name the groups that may use it; a `*` grant is never enough for those tools.

None of these tools takes the gateway's address or key as an argument, and none returns a secret.

## Guidance

| Tool | Use | Default groups | Notes |
|---|---|---|---|
| `get_dataset_query_guidance` | The workflow and rules for the current engagement mode | Tier1, SOC, Security, Admin | Read it first; it wins over this file |
| `get_log_search_guidance` | Older guidance for the simple row search | Tier1, SOC, Security, Admin | |
| `get_xql_help` | A short, tested recipe for one XQL topic, with a documentation link | Tier1, SOC, Security, Admin | |

## Engagement

| Tool | Use | Default groups | Notes |
|---|---|---|---|
| `set_engagement` | Record the mode, case and scope before the first query | Tier1, SOC, Security, Admin | Re-list tools afterwards |
| `get_engagement` | The current scope, mode policy, recorded spend and quota position | Tier1, SOC, Security, Admin | |
| `record_fact` | Record a finding tied to the `query_id` that proves it | Tier1, SOC, Security, Admin | |
| `get_engagement_log` | Recorded facts and queries for this session or one of your cases | Tier1, SOC, Security, Admin | |

## Discovery and typed queries

| Tool | Use | Default groups | Notes |
|---|---|---|---|
| `find_datasets` | Datasets you may query, by topic, domain or entity type | Tier1, SOC, Security, Admin | |
| `list_log_datasets` | Datasets you may query, by name | Tier1, SOC, Security, Admin | |
| `discover_log_fields` | Observed fields of one dataset, from a bounded sample | Tier1, SOC, Security, Admin | Spends a little quota |
| `query_dataset` | One typed, cost-checked query over one dataset | Tier1, SOC, Security, Admin | Rows or aggregate; `dry_run` spends nothing |
| `continue_dataset_query` | The next page of a row query, from its cursor | Tier1, SOC, Security, Admin | |
| `search_logs` | A simple row search kept for older clients | Tier1, SOC, Security, Admin | Prefer `query_dataset` |

## Investigation helpers

| Tool | Use | Default groups | Notes |
|---|---|---|---|
| `resolve_entity` | Host names, addresses and users linked to one host, user or address | Tier1, SOC, Security, Admin | |
| `entity_activity` | What one user, computer, address or cloud resource has been doing | Tier1, SOC, Security, Admin | |
| `firewall_traffic` | Sessions between a source and a destination, by action, rule, app and port | Tier1, SOC, Security, Admin | |
| `firewall_verdict` | Whether the firewall blocks traffic to a destination, and which rules | Tier1, SOC, Security, Admin | |
| `dataset_health` | Whether a source is arriving, its fields and a few recent records | Tier1, SOC, Security, Admin | `check_expected` checks the operator's expected sources |
| `threat_intel_lookup` | What Cortex threat intelligence knows about one indicator | Tier1, SOC, Security, Admin | |
| `coverage_gap` | Hosts in one inventory that are missing from another | Tier1, SOC, Security, Admin | |

## Raw XQL and quota

| Tool | Use | Default groups | Notes |
|---|---|---|---|
| `validate_xql` | Check raw XQL and get fixed rewrites, without running it | Security, Admin | `probe` runs a tiny sample and needs the raw XQL grant |
| `execute_xql_query` | Run raw XQL that ends in a limit stage | Security, Admin | Privileged group and an all-datasets grant; hidden in `operations` and `unset` |
| `get_xql_query_quota` | Tenant XQL quota use and this gateway's quota position | Tier1, SOC, Security, Admin | |

## Cases, alerts and triage

| Tool | Use | Default groups | Notes |
|---|---|---|---|
| `get_cases` | Cases, filtered and paged | Tier1, SOC, Security, Admin | No XQL quota |
| `get_issues` | Alerts (issues), filtered and paged | Tier1, SOC, Security, Admin | No XQL quota |
| `get_case_details` | Alert detail and file artifacts for one case | Security, Admin | No XQL quota |
| `get_alert_playbook_run` | Which playbook ran on an alert and why it closed it | Security, Admin | No XQL quota |

## Tenant, assets and endpoints

| Tool | Use | Default groups | Notes |
|---|---|---|---|
| `get_tenant_info` | Tenant licence information | Security, Admin | |
| `get_assets` | All or filtered assets | Security, Admin | |
| `get_asset_by_id` | One asset by its id | Security, Admin | |
| `get_assessment_profile_results` | Assessment profile results | Security, Admin | |
| `get_vulnerabilities` | Vulnerabilities, with cursor paging | Security, Admin | Needs the tenant's posture management add-on |
| `get_filtered_endpoints` | Endpoints by id, status or platform | Security, Admin | Source of endpoint ids for actions |

## Learned facts

| Tool | Use | Default groups | Notes |
|---|---|---|---|
| `get_learned_facts` | What the gateway has learnt about fields, enum fields, absent fields, cost and timings | Tier1, SOC, Security, Admin | |
| `learning_digest` | What the learner changed in the last few days | Security, Admin | |
| `revert_learned` | Retire, pin or unpin one learned fact | Security, Admin | Also needs `LEARNING_ADMIN_GROUPS` |

## Endpoint scripts

| Tool | Use | Default groups | Notes |
|---|---|---|---|
| `list_endpoint_scripts` | Library scripts the operator allows | Off by default | `incident_response` and `threat_hunt` only |
| `run_endpoint_script` | Run one allowed library script on named endpoints | Off by default | `incident_response` and `threat_hunt` only; changes state; approval every time |
| `get_endpoint_script_run` | Status and results of your own script runs | Off by default | `incident_response` and `threat_hunt` only |

## File retrieval

| Tool | Use | Default groups | Notes |
|---|---|---|---|
| `retrieve_endpoint_files` | Copy named files off one endpoint to the gateway host | Off by default | `incident_response` and `threat_hunt` only; changes state; approval every time |

## Response actions

| Tool | Use | Default groups | Notes |
|---|---|---|---|
| `isolate_endpoint` | Network-isolate endpoints | Off by default | `incident_response` and `threat_hunt` only; changes state; approval every time; undone by `unisolate_endpoint` |
| `unisolate_endpoint` | Release endpoints from isolation | Off by default | `incident_response` and `threat_hunt` only; changes state; approval every time |
| `quarantine_file` | Quarantine one file, by path and SHA-256, on named endpoints | Off by default | `incident_response` and `threat_hunt` only; changes state; approval every time; undone by `restore_file` |
| `restore_file` | Restore a quarantined file on one endpoint | Off by default | `incident_response` and `threat_hunt` only; changes state; approval every time |
| `block_hash` | Add SHA-256 hashes to the block list | Off by default | `incident_response` and `threat_hunt` only; changes state; approval every time |
| `allow_hash` | Add SHA-256 hashes to the allow list | Off by default | `incident_response` and `threat_hunt` only; changes state; approval every time |
| `scan_endpoint` | Start a malware scan on named endpoints | Off by default | `incident_response` and `threat_hunt` only; changes state; approval every time |
| `update_case` | Change a case's status, resolution or assignee | Off by default | `incident_response` and `threat_hunt` only; changes state; approval every time |
| `update_alert` | Change alerts' status and resolution | Off by default | `incident_response` and `threat_hunt` only; changes state; approval every time |
| `get_endpoint_action_status` | Status per endpoint of an endpoint action you started | Off by default | `incident_response` and `threat_hunt` only; read-only |
